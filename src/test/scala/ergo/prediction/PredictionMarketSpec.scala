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

class PredictionMarketSpec extends AnyFlatSpec with Matchers {

  private val CostLimit: Long       = 1_000_000L
  private val OneErg: Long          = 1_000_000_000L
  private val DummyTxId: ModifierId = bytesToId(Blake2b256.hash("PRED_DUMMY_TX".getBytes("UTF-8")))
  private val MarketNft: Array[Byte] = Blake2b256.hash("ERGO_PREDICTION_MARKET_NFT_V1".getBytes("UTF-8"))
  private val YesToken: Array[Byte]  = Blake2b256.hash("ERGO_PREDICTION_YES_SHARE_V1".getBytes("UTF-8"))
  private val NoToken: Array[Byte]   = Blake2b256.hash("ERGO_PREDICTION_NO_SHARE_V1".getBytes("UTF-8"))
  private val OracleNft: Array[Byte] = Blake2b256.hash("ERGO_PREDICTION_ORACLE_NFT_V1".getBytes("UTF-8"))
  private val BlindNft: Array[Byte]  = Blake2b256.hash("ERGO_PREDICTION_BLIND_NFT_V1".getBytes("UTF-8"))

  private def tok(id: Array[Byte], amt: Long): (TokenId, Long) = (Digest32Coll @@ id.toColl, amt)
  private def be64(v: Long): Array[Byte] = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array()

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
  // SUITE 1: BinaryPredictionMarket — Tokenized YES/NO Pari-Mutuel + 0-Sig Oracle Resolution
  // =================================================================================================
  "BinaryPredictionMarket (Tokenized Pari-Mutuel + dataInputs(0) Resolution)" should
    "sell YES/NO shares, resolve permissionlessly from authenticated oracle, pay exact 2.5x winners, block spoofed/stale oracles & loser claims, and refund on INVALID" in {
      println("\n=== 1. BINARY PREDICTION MARKET (Tokenized YES/NO + 0-Sig Oracle Resolution) ===")
      val (tree, bytes) = PredictionMarketContracts.compileV6(
        PredictionMarketContracts.BinaryPredictionMarketScript,
        PredictionMarketContracts.binaryEnv(MarketNft, YesToken, NoToken, OracleNft)
      )
      bytes.length should be < 4096

      val h0          = 2_700_000
      val closeHeight = h0 + 1_000L
      val unitErg     = OneErg
      val carrierErg  = 2_000_000L
      val initSupply  = 1_000_000L

      val mBox0 = new ErgoBox(
        carrierErg,
        tree,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 0L, 0L, 0L, carrierErg))),
        DummyTxId, 0.toShort, h0
      )

      // 1) Alice buys 4 YES shares (4 ERG)
      val candY = new ErgoBoxCandidate(
        mBox0.value + 4L * unitErg, tree, h0 + 10,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 0L, 0L, carrierErg)))
      )
      val (okY, costY, _) = verifySpend(mBox0, IndexedSeq(candY), h0 + 10, ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> LongConstant(4L)))).get
      okY shouldBe true
      println(f"[BinaryMarket Buy 4 YES]            ErgoTree=${bytes.length}%4d B | BlockCost=$costY%4d (${costY / 10000.0}%.2f%% of 1M)")

      val mBox1 = candY.toBox(DummyTxId, 0.toShort)

      // 2) Bob buys 6 NO shares (6 ERG) -> total betting pot = 10 ERG (4 YES vs 6 NO => YES pays 2.5x!)
      val candN = new ErgoBoxCandidate(
        mBox1.value + 6L * unitErg, tree, h0 + 20,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 0L, carrierErg)))
      )
      val (okN, costN, _) = verifySpend(mBox1, IndexedSeq(candN), h0 + 20, ext = ContextExtension(Map(0.toByte -> LongConstant(1L), 1.toByte -> LongConstant(6L)))).get
      okN shouldBe true
      costN should be < 5000L

      val mBox2 = candN.toBox(DummyTxId, 0.toShort)

      // NEGATIVE 1: Spoofed oracle NFT attempting to resolve -> REJECTED!
      val fakeOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(Blake2b256.hash("FAKE_ORACLE".getBytes("UTF-8")), 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(closeHeight + 5L)), DummyTxId, 1.toShort, closeHeight.toInt
      )
      val resCand = new ErgoBoxCandidate(
        mBox2.value, tree, closeHeight.toInt + 5, mBox2.additionalTokens,
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(mBox2, IndexedSeq(resCand), closeHeight.toInt + 5, IndexedSeq(fakeOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "Spoofed oracle NFT"
      )

      // NEGATIVE 2: Stale oracle observation (R5 < closeHeight) -> REJECTED!
      val staleOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(closeHeight - 1L)), DummyTxId, 1.toShort, closeHeight.toInt
      )
      assertRejected(
        verifySpend(mBox2, IndexedSeq(resCand), closeHeight.toInt + 5, IndexedSeq(staleOracle), ContextExtension(Map(0.toByte -> LongConstant(2L)))),
        "Stale oracle height < closeHeight"
      )

      // 3) PERMISSIONLESS 0-SIG ORACLE RESOLUTION (outcome = 1 -> YES WINS!)
      val realOracle = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(closeHeight + 2L)), DummyTxId, 1.toShort, closeHeight.toInt + 2
      )
      val (okRes, costRes, sigRes) = verifySpend(
        mBox2, IndexedSeq(resCand), closeHeight.toInt + 5, IndexedSeq(realOracle),
        ContextExtension(Map(0.toByte -> LongConstant(2L)))
      ).get
      okRes shouldBe true
      sigRes shouldBe 0
      println(f"[BinaryMarket 0-Sig Oracle Resolve] Proof=${sigRes}%2d B | BlockCost=$costRes%4d (${costRes / 10000.0}%.2f%% of 1M)")

      val mBoxResolved = resCand.toBox(DummyTxId, 0.toShort)

      // 4) Alice redeems 4 YES shares -> collects 4 * 10 / 4 = 10.000 ERG (2.5x return!)
      val claimYesCand = new ErgoBoxCandidate(
        mBoxResolved.value - 10L * unitErg, tree, closeHeight.toInt + 10,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 1L, carrierErg)))
      )
      val (okClaim, costClaim, sigClaim) = verifySpend(
        mBoxResolved, IndexedSeq(claimYesCand), closeHeight.toInt + 10,
        ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(4L)))
      ).get
      okClaim shouldBe true
      sigClaim shouldBe 0
      println(f"[BinaryMarket 2.5x Winner Claim]    Payout=10.0 ERG | BlockCost=$costClaim%4d (${costClaim / 10000.0}%.2f%% of 1M)")

      // NEGATIVE 3: Over-draining even 1 nanoERG above exact proportional payout -> REJECTED!
      val overDrain = new ErgoBoxCandidate(
        mBoxResolved.value - (10L * unitErg + 1L), tree, closeHeight.toInt + 10,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply), tok(NoToken, initSupply - 6L)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(mBoxResolved, IndexedSeq(overDrain), closeHeight.toInt + 10, ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(4L)))),
        "1-nanoERG over-drain on claim"
      )

      // NEGATIVE 4: Loser Bob tries to redeem 6 NO shares when YES won -> REJECTED!
      val loserClaim = new ErgoBoxCandidate(
        mBoxResolved.value - 6L * unitErg, tree, closeHeight.toInt + 10,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 1L, carrierErg)))
      )
      assertRejected(
        verifySpend(mBoxResolved, IndexedSeq(loserClaim), closeHeight.toInt + 10, ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(6L)))),
        "Losing NO shares claiming on YES win"
      )

      // 5) INVALID outcome (3) refunds Bob's 6 NO shares 1:1 (6.0 ERG)
      val invalidBox = new ErgoBox(
        mBox2.value, tree, mBox2.additionalTokens,
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 3L, carrierErg))),
        DummyTxId, 0.toShort, closeHeight.toInt + 5
      )
      val refundCand = new ErgoBoxCandidate(
        invalidBox.value - 6L * unitErg, tree, closeHeight.toInt + 10,
        Colls.fromItems(tok(MarketNft, 1L), tok(YesToken, initSupply - 4L), tok(NoToken, initSupply)),
        Map(R4 -> LongArrayConstant(Array(closeHeight, unitErg, 4L, 6L, 3L, carrierErg)))
      )
      verifySpend(invalidBox, IndexedSeq(refundCand), closeHeight.toInt + 10, ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 1.toByte -> LongConstant(6L)))).get._1 shouldBe true
    }

  // =================================================================================================
  // SUITE 2: SealedParimutuelBet — Anti-Herding Commit-Reveal Blind Betting via AvlTree 0x07
  // =================================================================================================
  "SealedParimutuelBet (Anti-Herding Commit-Reveal Blind Pool)" should
    "accept sealed bets, reveal honest sides, forfeit an unrevealed whale's stake to honest winners, and block double-claim or unrevealed claims" in {
      println("\n=== 2. SEALED PARIMUTUEL BET (Commit-Reveal AvlTree 0x07 + Unrevealed Forfeit) ===")
      val (tree, bytes) = PredictionMarketContracts.compileV6(
        PredictionMarketContracts.SealedParimutuelBetScript,
        PredictionMarketContracts.blindEnv(BlindNft, OracleNft)
      )
      bytes.length should be < 4096

      val avlProver  = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(9))
      def avlData    = AvlTreeData(avlProver.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))
      def commitKey(side: Byte, salt: Array[Byte], payHash: Array[Byte]): Array[Byte] =
        Blake2b256.hash(Array(side) ++ salt ++ payHash)

      val h0         = 2_800_000
      val commitEnd  = h0 + 500L
      val revealEnd  = h0 + 1_000L
      val minBet     = OneErg
      val carrierErg = 2_000_000L

      val aliceTree  = p2pkTree()
      val aliceHash  = Blake2b256.hash(aliceTree.bytes)
      val aliceSalt  = Blake2b256.hash("ALICE_BLIND_SALT_01".getBytes("UTF-8"))
      val aliceKey   = commitKey(1.toByte, aliceSalt, aliceHash) // YES, 5 ERG

      val whaleTree  = p2pkTree()
      val whaleHash  = Blake2b256.hash(whaleTree.bytes)
      val whaleSalt  = Blake2b256.hash("WHALE_FREE_OPTION_SALT".getBytes("UTF-8"))
      val whaleKey   = commitKey(2.toByte, whaleSalt, whaleHash) // NO, 15 ERG (will REFUSE to reveal!)

      val bBox0 = new ErgoBox(
        carrierErg, tree, Colls.fromItems(tok(BlindNft, 1L)),
        Map(
          R4 -> AvlTreeConstant(avlData),
          R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, 0L, 0L, 0L, 0L, carrierErg))
        ),
        DummyTxId, 0.toShort, h0
      )

      // 1) Alice commits 5 ERG (sealed YES)
      avlProver.performOneOperation(Insert(ADKey @@ aliceKey, ADValue @@ (Array(0.toByte) ++ be64(5L * OneErg)))).get
      val pfCommitA = avlProver.generateProof()
      val candC1 = new ErgoBoxCandidate(
        bBox0.value + 5L * OneErg, tree, h0 + 10, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(avlData), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, 5L * OneErg, 0L, 0L, 0L, carrierErg)))
      )
      val (okC1, costC1, _) = verifySpend(
        bBox0, IndexedSeq(candC1), h0 + 10,
        ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(aliceKey), 2.toByte -> LongConstant(5L * OneErg), 3.toByte -> ByteArrayConstant(pfCommitA)))
      ).get
      okC1 shouldBe true
      println(f"[SealedBet Blind Commit]            ErgoTree=${bytes.length}%4d B | BlockCost=$costC1%4d (${costC1 / 10000.0}%.2f%% of 1M)")

      val bBox1 = candC1.toBox(DummyTxId, 0.toShort)

      // 2) Whale commits 15 ERG (sealed NO) — totalPool = 20 ERG!
      avlProver.performOneOperation(Insert(ADKey @@ whaleKey, ADValue @@ (Array(0.toByte) ++ be64(15L * OneErg)))).get
      val pfCommitW = avlProver.generateProof()
      val candC2 = new ErgoBoxCandidate(
        bBox1.value + 15L * OneErg, tree, h0 + 20, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(avlData), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, 20L * OneErg, 0L, 0L, 0L, carrierErg)))
      )
      verifySpend(
        bBox1, IndexedSeq(candC2), h0 + 20,
        ext = ContextExtension(Map(0.toByte -> LongConstant(0L), 1.toByte -> ByteArrayConstant(whaleKey), 2.toByte -> LongConstant(15L * OneErg), 3.toByte -> ByteArrayConstant(pfCommitW)))
      ).get._1 shouldBe true

      val bBox2 = candC2.toBox(DummyTxId, 0.toShort)

      // 3) Reveal Window: Alice honestly reveals YES (5 ERG); Whale tries a free-option attack and DOES NOT REVEAL!
      avlProver.performOneOperation(Lookup(ADKey @@ aliceKey)).get
      val pfLookupA = avlProver.generateProof()
      avlProver.performOneOperation(Update(ADKey @@ aliceKey, ADValue @@ (Array(1.toByte) ++ be64(5L * OneErg)))).get
      val pfUpdateA = avlProver.generateProof()

      val candRevA = new ErgoBoxCandidate(
        bBox2.value, tree, commitEnd.toInt + 10, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(avlData), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, 20L * OneErg, 5L * OneErg, 0L, 0L, carrierErg)))
      )
      val extRevA = ContextExtension(
        Map(
          0.toByte -> LongConstant(1L),
          2.toByte -> LongConstant(5L * OneErg),
          3.toByte -> ByteArrayConstant(pfLookupA),
          4.toByte -> ByteArrayConstant(pfUpdateA),
          5.toByte -> ByteConstant(1.toByte),
          6.toByte -> ByteArrayConstant(aliceSalt),
          7.toByte -> ByteArrayConstant(aliceHash)
        )
      )
      val (okRevA, costRevA, _) = verifySpend(bBox2, IndexedSeq(candRevA), commitEnd.toInt + 10, ext = extRevA).get
      okRevA shouldBe true
      println(f"[SealedBet Honest Reveal]           BlockCost=$costRevA%4d (${costRevA / 10000.0}%.2f%% of 1M)")

      val bBox3 = candRevA.toBox(DummyTxId, 0.toShort)

      // 4) Oracle Resolves YES (outcome = 1) at revealEnd + 5
      val oracleBox = new ErgoBox(
        1_000_000L, p2pkTree(), Colls.fromItems(tok(OracleNft, 1L)),
        Map(R4 -> LongConstant(1L), R5 -> LongConstant(revealEnd + 2L)), DummyTxId, 1.toShort, revealEnd.toInt + 2
      )
      val candRes = new ErgoBoxCandidate(
        bBox3.value, tree, revealEnd.toInt + 5, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(avlData), R5 -> LongArrayConstant(Array(commitEnd, revealEnd, minBet, 20L * OneErg, 5L * OneErg, 0L, 1L, carrierErg)))
      )
      verifySpend(bBox3, IndexedSeq(candRes), revealEnd.toInt + 5, IndexedSeq(oracleBox), ContextExtension(Map(0.toByte -> LongConstant(2L)))).get._1 shouldBe true
      val bBox4 = candRes.toBox(DummyTxId, 0.toShort)

      // NEGATIVE: Unrevealed Whale tries to claim (even if oracle resolved INVALID/NO, status is still 0x00 SEALED!) -> REJECTED!
      val badWhaleProver = new BatchAVLProver[Digest32, Blake2b256.type](keyLength = 32, valueLengthOpt = Some(9))
      badWhaleProver.performOneOperation(Insert(ADKey @@ aliceKey, ADValue @@ (Array(1.toByte) ++ be64(5L * OneErg)))).get
      badWhaleProver.performOneOperation(Insert(ADKey @@ whaleKey, ADValue @@ (Array(0.toByte) ++ be64(15L * OneErg)))).get
      badWhaleProver.generateProof()
      badWhaleProver.performOneOperation(Lookup(ADKey @@ whaleKey)).get
      val pfWL = badWhaleProver.generateProof()
      badWhaleProver.performOneOperation(Remove(ADKey @@ whaleKey)).get
      val pfWR = badWhaleProver.generateProof()
      val badWhaleSucc = new ErgoBoxCandidate(
        bBox4.value - 15L * OneErg, tree, revealEnd.toInt + 10, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(AvlTreeData(badWhaleProver.digest.toColl, AvlTreeFlags.AllOperationsAllowed, 32, Some(9))), R5 -> bBox4.additionalRegisters(R5))
      )
      val badWhalePay = new ErgoBoxCandidate(15L * OneErg, whaleTree, revealEnd.toInt + 10, Colls.emptyColl, Map(R4 -> ByteArrayConstant(bBox4.id)))
      assertRejected(
        verifySpend(
          bBox4, IndexedSeq(badWhaleSucc, badWhalePay), revealEnd.toInt + 10,
          ext = ContextExtension(Map(0.toByte -> LongConstant(3L), 2.toByte -> LongConstant(15L * OneErg), 3.toByte -> ByteArrayConstant(pfWL), 4.toByte -> ByteArrayConstant(pfWR), 5.toByte -> ByteConstant(2.toByte), 6.toByte -> ByteArrayConstant(whaleSalt), 7.toByte -> ByteArrayConstant(whaleHash)))
        ),
        "Unrevealed whale cannot claim forfeited stake"
      )

      // 5) Alice claims her 5 ERG + Whale's 15 ERG forfeited stake = 20.000 ERG (4.0x!)
      avlProver.performOneOperation(Lookup(ADKey @@ aliceKey)).get
      val pfClaimL = avlProver.generateProof()
      avlProver.performOneOperation(Remove(ADKey @@ aliceKey)).get
      val pfClaimR = avlProver.generateProof()
      val succAfterClaim = new ErgoBoxCandidate(
        bBox4.value - 20L * OneErg, tree, revealEnd.toInt + 10, Colls.fromItems(tok(BlindNft, 1L)),
        Map(R4 -> AvlTreeConstant(avlData), R5 -> bBox4.additionalRegisters(R5))
      )
      val alicePayout = new ErgoBoxCandidate(20L * OneErg, aliceTree, revealEnd.toInt + 10, Colls.emptyColl, Map(R4 -> ByteArrayConstant(bBox4.id)))
      val extClaimA = ContextExtension(
        Map(
          0.toByte -> LongConstant(3L),
          2.toByte -> LongConstant(5L * OneErg),
          3.toByte -> ByteArrayConstant(pfClaimL),
          4.toByte -> ByteArrayConstant(pfClaimR),
          5.toByte -> ByteConstant(1.toByte),
          6.toByte -> ByteArrayConstant(aliceSalt),
          7.toByte -> ByteArrayConstant(aliceHash)
        )
      )
      val (okClaimA, costClaimA, _) = verifySpend(bBox4, IndexedSeq(succAfterClaim, alicePayout), revealEnd.toInt + 10, ext = extClaimA).get
      okClaimA shouldBe true
      println(f"[SealedBet 4.0x Winner+Forfeit Pay] Payout=20.0 ERG | BlockCost=$costClaimA%4d (${costClaimA / 10000.0}%.2f%% of 1M)")

      // NEGATIVE: Alice tries to double-claim after removal from AvlTree 0x07 -> REJECTED!
      val bBox5 = succAfterClaim.toBox(DummyTxId, 0.toShort)
      assertRejected(verifySpend(bBox5, IndexedSeq(succAfterClaim, alicePayout), revealEnd.toInt + 11, ext = extClaimA), "Double-claim after AVL removal")
    }
}
