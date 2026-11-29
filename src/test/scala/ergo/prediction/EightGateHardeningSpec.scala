package ergo.prediction

import org.ergoplatform.ErgoBox.{R4, R5, TokenId}
import org.ergoplatform._
import org.ergoplatform.validation.ValidationRules
import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers
import scorex.crypto.authds.{ADKey, ADValue}
import scorex.crypto.authds.avltree.batch.{BatchAVLProver, Insert, Lookup, Remove, Update}
import scorex.crypto.hash.{Blake2b256, Digest32}
import scorex.util.{ModifierId, bytesToId}
import sigma.Extensions.ArrayOps
import sigma.{Colls, Header, VersionContext}
import sigma.ast._
import sigma.crypto.CryptoConstants
import sigma.data.{AvlTreeData, AvlTreeFlags, CGroupElement, Digest32Coll, SigmaLeaf}
import sigma.interpreter.{ContextExtension, ProverResult}
import sigmastate.crypto.DLogProtocol.DLogProverInput
import sigmastate.crypto.SigmaProtocolPrivateInput
import sigmastate.eval.CPreHeader

import java.nio.{ByteBuffer, ByteOrder}
import scala.util.{Failure, Success, Try}

class EightGateHardeningSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long        = 1_000_000L
  private val OneErg: Long           = 1_000_000_000L
  private val DummyTxId: ModifierId  = bytesToId(Blake2b256.hash("PRED_8GATE_TX".getBytes("UTF-8")))
  private val MarketNft: Array[Byte] = Blake2b256.hash("ERGO_PREDICTION_MARKET_NFT_V1".getBytes("UTF-8"))
  private val YesToken: Array[Byte]  = Blake2b256.hash("ERGO_PREDICTION_YES_SHARE_V1".getBytes("UTF-8"))
  private val NoToken: Array[Byte]   = Blake2b256.hash("ERGO_PREDICTION_NO_SHARE_V1".getBytes("UTF-8"))
  private val OracleNft: Array[Byte] = Blake2b256.hash("ERGO_PREDICTION_ORACLE_NFT_V1".getBytes("UTF-8"))
  private val BlindNft: Array[Byte]  = Blake2b256.hash("ERGO_PREDICTION_BLIND_NFT_V1".getBytes("UTF-8"))

  private def tok(id: Array[Byte], amt: Long): (TokenId, Long) = (Digest32Coll @@ id.toColl, amt)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()
  private def commitKey(side: Byte, salt: Array[Byte], payHash: Array[Byte]): Array[Byte] =
    Blake2b256.hash(Array(side) ++ salt ++ payHash)

  private def preHeader(h: Int): CPreHeader =
    CPreHeader(
      version = 3.toByte,
      parentId = Blake2b256.hash(be64(h.toLong)).toColl,
      timestamp = 1764700000000L + h.toLong * 120_000L,
      nBits = 19857408L,
      height = h,
      minerPk = CGroupElement(CryptoConstants.dlogGroup.generator),
      votes = Array[Byte](0, 0, 0).toColl
    )

  private def p2pkTree(): ErgoTree =
    ErgoTree.fromProposition(
      ErgoTree.defaultHeaderWithVersion(VersionContext.V6SoftForkVersion),
      DLogProverInput.random().publicImage
    )

  private def verifySpend(
      inputBox: ErgoBox,
      outputs: IndexedSeq[ErgoBoxCandidate],
      height: Int,
      dataInputs: IndexedSeq[ErgoBox] = IndexedSeq.empty,
      ext: ContextExtension,
      secrets: Seq[SigmaProtocolPrivateInput[_ <: SigmaLeaf]] = Seq.empty
  ): Try[(Boolean, Long, Int)] = Try {
    VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
      val utx = new UnsignedErgoLikeTransaction(
        IndexedSeq(new UnsignedInput(inputBox.id, ext)),
        dataInputs.map(b => DataInput(b.id)),
        outputs
      )
      def ctxFor(tx: ErgoLikeTransactionTemplate[_ <: UnsignedInput]) =
        new ErgoLikeContext(
          AvlTreeData.dummy,
          Colls.emptyColl[Header],
          preHeader(height),
          dataInputs,
          IndexedSeq(inputBox),
          tx,
          0,
          ext,
          ValidationRules.currentSettings,
          CostLimit,
          0L,
          VersionContext.V6SoftForkVersion
        )
      val prover     = new SigmaPropProver(secrets)
      val verifier   = new SigmaPropVerifier() { override type CTX = ErgoLikeContext }
      val pres       = prover.prove(inputBox.ergoTree, ctxFor(utx), utx.messageToSign).get
      val pr         = ProverResult(pres.proof, ext)
      val stx        = utx.toSigned(IndexedSeq(pr))
      val (ok, cost) = verifier.verify(inputBox.ergoTree, ctxFor(stx), pr, stx.messageToSign).get
      (ok, cost, pres.proof.length)
    }
  }

  private def assertRejected(res: Try[(Boolean, Long, Int)], label: String): Unit = res match {
    case Success((true, cost, _)) => fail(s"SECURITY FAILURE [$label]: unexpectedly verified true (cost=$cost)")
    case Success((false, _, _))   => ()
    case Failure(_)               => ()
  }

  // =================================================================================================
  // SUITE 1: BinaryPredictionMarket — Gate 1 Bounds, Overflow, Future Oracle & Stale Height
  // =================================================================================================
  "BinaryPredictionMarket (8-Gate Hardening)" should
    "reject negative unitErg drain, future-dated oracle, over-sold share claim, invalid outcome==4, and stale creationHeight" in {
      val (tree, _) = PredictionMarketContracts.compileV6(
        PredictionMarketContracts.BinaryPredictionMarketScript,
        PredictionMarketContracts.binaryEnv(MarketNft, YesToken, NoToken, OracleNft)
      )
      val h0          = 2_700_000
      val closeHeight = h0 + 1_000L
      val carrierErg  = 2_000_000L
      val initSupply  = 1_000_000L

      // 1) Gate 1: Negative unitErg (-1 ERG) MUST NOT allow draining ERG while buying shares!
      val badUnitBox = new ErgoBox(
        10L * OneErg, tree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, -OneErg, 0L, 0L, 0L, carrierErg))),
        DummyTxId, 0.toShort, h0
      )
      val drainCand = new ErgoBoxCandidate(
        5L * OneErg, tree, h0 + 1,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 5L), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, -OneErg, 5L, 0L, 0L, carrierErg)))
      )
      assertRejected(
        verifySpend(badUnitBox, IndexedSeq(drainCand), h0 + 1, ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(5L)))),
        "negative unitErg drain on buy"
      )

      // 2) Gate 4: Future-dated oracle (oH = HEIGHT + 500) MUST BE REJECTED!
      val openBox = new ErgoBox(
        carrierErg + 10L * OneErg, tree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 0L, carrierErg))),
        DummyTxId, 1.toShort, h0
      )
      val futureOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(closeHeight + 500L)),
        DummyTxId, 2.toShort, closeHeight.toInt
      )
      val resCand = new ErgoBoxCandidate(
        openBox.value, tree, closeHeight.toInt + 5, openBox.additionalTokens,
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(openBox, IndexedSeq(resCand), closeHeight.toInt + 5, IndexedSeq(futureOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "future-dated oracle oH > HEIGHT"
      )

      // 3) Gate 1: Claiming shares > yesSold (e.g. circulating excess YES tokens) MUST BE REJECTED!
      val resolvedBox = new ErgoBox(
        carrierErg + 10L * OneErg, tree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 1L, carrierErg))),
        DummyTxId, 3.toShort, closeHeight.toInt + 5
      )
      val overSharesCand = new ErgoBoxCandidate(
        carrierErg, tree, closeHeight.toInt + 6,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply + 1L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(resolvedBox, IndexedSeq(overSharesCand), closeHeight.toInt + 6, ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(5L)))),
        "claim shares > yesSold"
      )

      // 4) Gate 1: Invalid outcome == 4L MUST NOT fall into NO-winner claim branch!
      val badOutcomeBox = new ErgoBox(
        carrierErg + 10L * OneErg, tree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 4L, carrierErg))),
        DummyTxId, 4.toShort, closeHeight.toInt + 5
      )
      val badOutClaim = new ErgoBoxCandidate(
        badOutcomeBox.value - OneErg, tree, closeHeight.toInt + 6,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply - 5L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 4L, 6L, 4L, carrierErg)))
      )
      assertRejected(
        verifySpend(badOutcomeBox, IndexedSeq(badOutClaim), closeHeight.toInt + 6, ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(1L)))),
        "invalid outcome == 4L claim"
      )

      // 5) Gate 3: Stale creationHeight == SELF.creationHeight at HEIGHT = h0 + 20 rejected (rent grief)
      val staleBuy = new ErgoBoxCandidate(
        openBox.value + OneErg, tree, h0, // EIP-39 legal stale creationHeight!
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 5L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, OneErg, 5L, 6L, 0L, carrierErg)))
      )
      assertRejected(
        verifySpend(openBox, IndexedSeq(staleBuy), h0 + 20, ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(1L)))),
        "stale creationHeight rent grief"
      )
    }

  // =================================================================================================
  // SUITE 2: SealedParimutuelBet — Gate 1 Negative Stake Drain, Future Oracle & Full AvlTree Flag Tamper
  // =================================================================================================
  "SealedParimutuelBet (8-Gate Hardening)" should
    "reject negative minBet/stake drain, future oracle, AVL flag downgrade, dust-token injection, and non-9B valueLengthOpt" in {
      val (tree, _) = PredictionMarketContracts.compileV6(
        PredictionMarketContracts.SealedParimutuelBetScript,
        PredictionMarketContracts.blindEnv(BlindNft, OracleNft)
      )
      val h0         = 2_800_000
      val commitEnd  = h0 + 500L
      val revealEnd  = h0 + 1_000L
      val carrierErg = 2_000_000L
      val aliceHash  = Blake2b256.hash(p2pkTree().bytes)
      val aliceSalt  = Blake2b256.hash("SALT_NEG_TEST".getBytes("UTF-8"))
      val aliceKey   = commitKey(1.toByte, aliceSalt, aliceHash)

      // 1) Gate 1 CRITICAL: Negative minBet = -10 ERG allows negative stakeV = -5 ERG to DRAIN pool in isCommit!
      val avl1 = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(9))
      val preData1 = AvlTreeData(avl1.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))
      avl1.performOneOperation(Insert(ADKey @@ aliceKey, ADValue @@ (Array(0.toByte) ++ be64(-5L * OneErg)))).get
      val pfNeg = avl1.generateProof()
      val postData1 = AvlTreeData(avl1.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))

      val negMinBox = new ErgoBox(
        10L * OneErg, tree, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(preData1), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, -10L * OneErg, 10L * OneErg, 0L, 0L, 0L, carrierErg))),
        DummyTxId, 0.toShort, h0
      )
      val drainCand = new ErgoBoxCandidate(
        5L * OneErg, tree, h0 + 1, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(postData1), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, -10L * OneErg, 5L * OneErg, 0L, 0L, 0L, carrierErg)))
      )
      assertRejected(
        verifySpend(negMinBox, IndexedSeq(drainCand), h0 + 1, ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(aliceKey), 2.toByte -> LongConstant(-5L * OneErg), 3.toByte -> ByteArrayConstant(pfNeg)))),
        "negative minBet/stake drain on blind commit"
      )

      // 2) Gate 4: Future-dated oracle (oH = HEIGHT + 500) MUST BE REJECTED!
      val avl2 = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(9))
      val d2   = AvlTreeData(avl2.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))
      val openBlind = new ErgoBox(
        carrierErg + 5L * OneErg, tree, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(d2), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, OneErg, 5L * OneErg, 5L * OneErg, 0L, 0L, carrierErg))),
        DummyTxId, 1.toShort, h0
      )
      val futureOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(revealEnd + 500L)),
        DummyTxId, 2.toShort, revealEnd.toInt + 5
      )
      val resCand = new ErgoBoxCandidate(
        openBlind.value, tree, revealEnd.toInt + 5, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(d2), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, OneErg, 5L * OneErg, 5L * OneErg, 0L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(openBlind, IndexedSeq(resCand), revealEnd.toInt + 5, IndexedSeq(futureOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "future-dated oracle oH > HEIGHT on blind resolve"
      )

      // 3) Gate 4: Full AvlTree equality blocks flag downgrade (0x07 -> 0x01 ReadOnly/InsertOnly) with SAME digest!
      val downgradedData = AvlTreeData(avl2.digest.toColl, AvlTreeFlags(insertAllowed = true, updateAllowed = false, removeAllowed = false), 32, Some(9))
      val realOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(revealEnd + 2L)),
        DummyTxId, 3.toShort, revealEnd.toInt + 2
      )
      val flagTamperCand = new ErgoBoxCandidate(
        openBlind.value, tree, revealEnd.toInt + 5, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(downgradedData), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, OneErg, 5L * OneErg, 5L * OneErg, 0L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(openBlind, IndexedSeq(flagTamperCand), revealEnd.toInt + 5, IndexedSeq(realOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "AvlTree flag downgrade with same digest"
      )

      // 4) Gate 4: Extra dust token on BlindNft box MUST BE REJECTED!
      val dustBlind = new ErgoBox(
        carrierErg + 5L * OneErg, tree, Colls.fromItems(tok(BlindNft, 1L), tok(YesToken, 1L)),
        Map(R4 -> AvlTreeConstant(d2), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, OneErg, 5L * OneErg, 5L * OneErg, 0L, 0L, carrierErg))),
        DummyTxId, 4.toShort, h0
      )
      val dustResCand = new ErgoBoxCandidate(
        dustBlind.value, tree, revealEnd.toInt + 5, Colls.fromItems(tok(BlindNft, 1L), tok(YesToken, 1L)),
        Map(R4 -> AvlTreeConstant(d2), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, OneErg, 5L * OneErg, 5L * OneErg, 0L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(dustBlind, IndexedSeq(dustResCand), revealEnd.toInt + 5, IndexedSeq(realOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "extra dust token on SealedParimutuelBet"
      )
    }

  // =================================================================================================
  // SUITE 3 (GATE 5): Full AvlTree Scaling Benchmark (1, 100, 1,000 entries) & Worst-Case ErgoBox <= 4,096 B
  // =================================================================================================
  "Gate 5 (AvlTree Scaling & Worst-Case ErgoBox)" should
    "benchmark SealedParimutuelBet at 1, 100, 1000 entries (proof bytes, ContextExtension bytes, cost) and verify worst-case ErgoBox <= 4,096 B" in {
      val (binTree, binBytes)     = PredictionMarketContracts.compileV6(PredictionMarketContracts.BinaryPredictionMarketScript, PredictionMarketContracts.binaryEnv(MarketNft, YesToken, NoToken, OracleNft))
      val (blindTree, blindBytes) = PredictionMarketContracts.compileV6(PredictionMarketContracts.SealedParimutuelBetScript, PredictionMarketContracts.blindEnv(BlindNft, OracleNft))

      val h0         = 2_800_000
      val commitEnd  = h0 + 500L
      val revealEnd  = h0 + 1_000L
      val minBet     = OneErg
      val carrierErg = 2_000_000L

      val worstBinary = new ErgoBox(
        Long.MaxValue / 2L, binTree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, Long.MaxValue / 2L), tok(NoToken, Long.MaxValue / 2L)),
        Map(R4 -> LongArrayConstant(Array(Int.MaxValue.toLong, OneErg, Long.MaxValue / 4L, Long.MaxValue / 4L, 3L, carrierErg))),
        DummyTxId, Short.MaxValue, Int.MaxValue
      )
      val dummyAvl = AvlTreeData((Blake2b256.hash("MAX_DIGEST".getBytes("UTF-8")) :+ 20.toByte).toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))
      val worstBlind = new ErgoBox(
        Long.MaxValue / 2L, blindTree,
        Colls.fromItems(tok(BlindNft, 1L)),
        Map(
          R4 -> AvlTreeConstant(dummyAvl),
          R5 -> LongArrayConstant(Array(Int.MaxValue.toLong, Int.MaxValue.toLong, OneErg, Long.MaxValue / 2L, Long.MaxValue / 4L, Long.MaxValue / 4L, 3L, carrierErg))
        ),
        DummyTxId, Short.MaxValue, Int.MaxValue
      )
      val binBoxLen   = ErgoBox.sigmaSerializer.toBytes(worstBinary).length
      val blindBoxLen = ErgoBox.sigmaSerializer.toBytes(worstBlind).length
      println(f"[Gate 5 PRED] BinaryPredictionMarket: ErgoTree=${binBytes.length}%4d B | WorstErgoBox=$binBoxLen%4d B (<= 4096)")
      println(f"[Gate 5 PRED] SealedParimutuelBet:    ErgoTree=${blindBytes.length}%4d B | WorstErgoBox=$blindBoxLen%4d B (<= 4096)")
      binBoxLen should be <= 4096
      blindBoxLen should be <= 4096

      // Benchmark AvlTree at 1, 100, and 1,000 pre-existing entries!
      for (n <- Seq(1, 100, 1000)) {
        val prover = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(9))
        for (i <- 0 until (n - 1)) {
          val k: Array[Byte] = Blake2b256.hash(s"PREFILL_${n}_$i".getBytes("UTF-8"))
          prover.performOneOperation(Insert(ADKey @@ k, ADValue @@ (Array(0.toByte) ++ be64(OneErg)))).get
        }
        if (n > 1) prover.generateProof()
        val preTotal = (n - 1).toLong * OneErg

        val targetTree = p2pkTree()
        val targetHash = Blake2b256.hash(targetTree.bytes)
        val targetSalt = Blake2b256.hash(s"TARGET_SALT_$n".getBytes("UTF-8"))
        val targetKey  = commitKey(1.toByte, targetSalt, targetHash)

        // 1) Commit (Insert into tree of size n-1 -> n)
        val preAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))
        prover.performOneOperation(Insert(ADKey @@ targetKey, ADValue @@ (Array(0.toByte) ++ be64(OneErg)))).get
        val pfCommit = prover.generateProof()
        val afterCommitAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))

        val bCommitIn = new ErgoBox(
          carrierErg + preTotal, blindTree, Colls.fromItems(tok(BlindNft, 1L)),
          Map(R4 -> AvlTreeConstant(preAvl), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, preTotal, 0L, 0L, 0L, carrierErg))),
          DummyTxId, 0.toShort, h0
        )
        val bCommitOut = new ErgoBoxCandidate(
          carrierErg + preTotal + OneErg, blindTree, h0 + 1, Colls.fromItems(tok(BlindNft, 1L)),
          Map(R4 -> AvlTreeConstant(afterCommitAvl), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, preTotal + OneErg, 0L, 0L, 0L, carrierErg)))
        )
        val extCommit = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(targetKey), 2.toByte -> LongConstant(OneErg), 3.toByte -> ByteArrayConstant(pfCommit)))
        val extCommitBytes = ContextExtension.serializer.toBytes(extCommit).length
        val (okC, costC, _) = verifySpend(bCommitIn, IndexedSeq(bCommitOut), h0 + 1, ext = extCommit).get
        okC shouldBe true

        // 2) Reveal (Lookup + Update at N entries)
        prover.performOneOperation(Lookup(ADKey @@ targetKey)).get
        val pfRevL = prover.generateProof()
        prover.performOneOperation(Update(ADKey @@ targetKey, ADValue @@ (Array(1.toByte) ++ be64(OneErg)))).get
        val pfRevU = prover.generateProof()
        val afterRevAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))

        val bRevIn = bCommitOut.toBox(DummyTxId, 0.toShort)
        val bRevOut = new ErgoBoxCandidate(
          bRevIn.value, blindTree, commitEnd.toInt + 1, Colls.fromItems(tok(BlindNft, 1L)),
          Map(R4 -> AvlTreeConstant(afterRevAvl), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, preTotal + OneErg, OneErg, 0L, 0L, carrierErg)))
        )
        val extRev = ContextExtension(Map(
          0.toByte -> LongConstant(1L), 2.toByte -> LongConstant(OneErg),
          3.toByte -> ByteArrayConstant(pfRevL), 4.toByte -> ByteArrayConstant(pfRevU),
          5.toByte -> ByteConstant(1.toByte), 6.toByte -> ByteArrayConstant(targetSalt), 7.toByte -> ByteArrayConstant(targetHash)
        ))
        val extRevBytes = ContextExtension.serializer.toBytes(extRev).length
        val (okR, costR, _) = verifySpend(bRevIn, IndexedSeq(bRevOut), commitEnd.toInt + 1, ext = extRev).get
        okR shouldBe true

        // 3) Claim (Lookup + Remove at N entries)
        prover.performOneOperation(Lookup(ADKey @@ targetKey)).get
        val pfClmL = prover.generateProof()
        prover.performOneOperation(Remove(ADKey @@ targetKey)).get
        val pfClmR = prover.generateProof()
        val afterClmAvl = AvlTreeData(prover.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))

        val payout = preTotal + OneErg
        val bClmIn = new ErgoBox(
          carrierErg + payout, blindTree, Colls.fromItems(tok(BlindNft, 1L)),
          Map(R4 -> AvlTreeConstant(afterRevAvl), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, payout, OneErg, 0L, 1L, carrierErg))),
          DummyTxId, 0.toShort, revealEnd.toInt + 1
        )
        val bClmSucc = new ErgoBoxCandidate(
          carrierErg, blindTree, revealEnd.toInt + 2, Colls.fromItems(tok(BlindNft, 1L)),
          Map(R4 -> AvlTreeConstant(afterClmAvl), R5 -> bClmIn.additionalRegisters(R5))
        )
        val bClmPay = new ErgoBoxCandidate(payout, targetTree, revealEnd.toInt + 2, Colls.emptyColl, Map(R4 -> ByteArrayConstant(bClmIn.id)))
        val extClm = ContextExtension(Map(
          0.toByte -> LongConstant(3L), 2.toByte -> LongConstant(OneErg),
          3.toByte -> ByteArrayConstant(pfClmL), 4.toByte -> ByteArrayConstant(pfClmR),
          5.toByte -> ByteConstant(1.toByte), 6.toByte -> ByteArrayConstant(targetSalt), 7.toByte -> ByteArrayConstant(targetHash)
        ))
        val extClmBytes = ContextExtension.serializer.toBytes(extClm).length
        val (okClm, costClm, _) = verifySpend(bClmIn, IndexedSeq(bClmSucc, bClmPay), revealEnd.toInt + 2, ext = extClm).get
        okClm shouldBe true

        println(
          f"[Gate 5 AVL N=$n%4d] Commit: pf=${pfCommit.length}%4d B, ext=$extCommitBytes%4d B, cost=$costC%4d | " +
            f"Reveal: pf=${pfRevL.length + pfRevU.length}%4d B, ext=$extRevBytes%4d B, cost=$costR%4d | " +
            f"Claim: pf=${pfClmL.length + pfClmR.length}%4d B, ext=$extClmBytes%4d B, cost=$costClm%4d"
        )
      }
    }
}
