package ergo.prediction

import org.ergoplatform.ErgoAddressEncoder
import sigma.Extensions.ArrayOps
import sigma.VersionContext
import sigma.ast.ErgoTree
import sigma.ast.syntax._
import sigma.compiler.SigmaCompiler
import sigma.compiler.ir.CompiletimeIRContext
import sigma.data.CAnyValue
import sigma.serialization.ErgoTreeSerializer
import sigmastate.interpreter.Interpreter.ScriptEnv

/**
  * Trustless Pari-Mutuel & Anti-Herding Commit-Reveal Prediction Markets on Ergo Sigma v6 (`treeVersion = 3`).
  *
  * Two plain-purpose reference contracts:
  *   1. `BinaryPredictionMarketScript`:
  *        Tokenized YES/NO pari-mutuel market vault holding pre-minted YES (`tokens(1)`) and NO (`tokens(2)`)
  *        share supplies backed 1:1 by ERG deposits. Resolves permissionlessly (0 signatures!) by reading an
  *        authenticated `CONTEXT.dataInputs(0)` oracle box (`oracleNftId`) with freshness check (`R5 >= closeHeight`).
  *        Guarantees exact BigInt proportional payouts, automatic refund on INVALID (`outcome == 3`) or zero-winner
  *        edge cases, and zero rounding drain.
  *   2. `SealedParimutuelBetScript`:
  *        Anti-herding blind betting pool backed by a single `AvlTree (0x07: Insert+Update+Remove)` state machine
  *        (`0x00 = SEALED -> 0x01/0x02 = REVEALED -> REMOVED on claim`). Bettors hide their YES/NO choice during
  *        the commit window so whales cannot copy smart money; bettors who fail to reveal before `revealEndHeight`
  *        automatically forfeit their stake into the winning pot!
  */
object PredictionMarketContracts {

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) =
    this.synchronized {
      VersionContext.withVersions(VersionContext.V6SoftForkVersion, VersionContext.V6SoftForkVersion) {
        implicit val IR: CompiletimeIRContext = new CompiletimeIRContext
        val compiler = SigmaCompiler(ErgoAddressEncoder.MainnetNetworkPrefix)
        val compiled = compiler.compile(env, source)
        val prop     = compiled.buildTree.asSigmaProp
        val header   = ErgoTree.headerWithVersion(ErgoTree.ConstantSegregationHeader, VersionContext.V6SoftForkVersion)
        val tree     = ErgoTree.fromProposition(header, prop)
        val bytes    = ErgoTreeSerializer.DefaultSerializer.serializeErgoTree(tree)
        (tree, bytes)
      }
    }

  def p2sAddress(tree: ErgoTree, mainnet: Boolean): String = {
    val prefix = if (mainnet) ErgoAddressEncoder.MainnetNetworkPrefix else ErgoAddressEncoder.TestnetNetworkPrefix
    ErgoAddressEncoder(prefix).fromProposition(tree).get.toString
  }

  // =================================================================================================
  // 1. BINARY PREDICTION MARKET (Tokenized YES/NO Pari-Mutuel + 0-Sig dataInputs(0) Resolution)
  // =================================================================================================
  val BinaryPredictionMarketScript: String =
    """{
      |  // tokens(0): (marketNftId, 1L)
      |  // tokens(1): (yesTokenId, remainingYesSupply)  (kept >= 1L so slot stays pinned)
      |  // tokens(2): (noTokenId,  remainingNoSupply)   (kept >= 1L so slot stays pinned)
      |  // R4: Coll(closeHeight, unitErg, yesSold, noSold, outcome, carrierErg)
      |  //     outcome: 0 = OPEN, 1 = YES_WINS, 2 = NO_WINS, 3 = INVALID_REFUND
      |  val toksOk =
      |    SELF.tokens.size == 3 &&
      |    SELF.tokens(0)._1 == marketNftId && SELF.tokens(0)._2 == 1L &&
      |    SELF.tokens(1)._1 == yesTokenId &&
      |    SELF.tokens(2)._1 == noTokenId
      |
      |  val st           = SELF.R4[Coll[Long]].getOrElse(Coll[Long]())
      |  val shapeOk      = toksOk && st.size == 6 && OUTPUTS.size >= 1
      |  val closeHeight  = if (shapeOk) st(0) else 0L
      |  val unitErg      = if (shapeOk) st(1) else 0L
      |  val yesSold      = if (shapeOk) st(2) else -1L
      |  val noSold       = if (shapeOk) st(3) else -1L
      |  val outcome      = if (shapeOk) st(4) else -1L
      |  val carrierErg   = if (shapeOk) st(5) else 0L
      |  val stateOk      =
      |    shapeOk &&
      |    closeHeight > 0L &&
      |    unitErg > 0L &&
      |    yesSold >= 0L &&
      |    noSold >= 0L &&
      |    outcome >= 0L && outcome <= 3L &&
      |    carrierErg >= 1000000L &&
      |    SELF.value >= carrierErg
      |
      |  val succ         = OUTPUTS(0)
      |  val succR4       = succ.R4[Coll[Long]].getOrElse(Coll[Long]())
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens.size == 3 &&
      |    succ.tokens(0) == SELF.tokens(0) &&
      |    succ.tokens(1)._1 == yesTokenId &&
      |    succ.tokens(2)._1 == noTokenId &&
      |    succR4.size == 6 &&
      |    // Application-level storage-rent freshness guard (prevents stale creationHeight griefing)
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.creationInfo._1 <= HEIGHT
      |
      |  val mode = getVar[Long](0).getOrElse(-1L)
      |
      |  // Branch 0: Buy YES shares (OPEN && HEIGHT < closeHeight)
      |  val isBuyYes = if (succCoreOk && mode == 0L && outcome == 0L && HEIGHT.toLong < closeHeight) {
      |    val shares = getVar[Long](1).getOrElse(0L)
      |    shares > 0L &&
      |    shares < SELF.tokens(1)._2 &&
      |    shares <= (9223372036854775807L - yesSold) &&
      |    succ.value.toBigInt >= SELF.value.toBigInt + shares.toBigInt * unitErg.toBigInt &&
      |    succ.tokens(1)._2 == SELF.tokens(1)._2 - shares &&
      |    succ.tokens(2)._2 == SELF.tokens(2)._2 &&
      |    succR4 == Coll(closeHeight, unitErg, yesSold + shares, noSold, 0L, carrierErg)
      |  } else false
      |
      |  // Branch 1: Buy NO shares (OPEN && HEIGHT < closeHeight)
      |  val isBuyNo = if (succCoreOk && mode == 1L && outcome == 0L && HEIGHT.toLong < closeHeight) {
      |    val shares = getVar[Long](1).getOrElse(0L)
      |    shares > 0L &&
      |    shares < SELF.tokens(2)._2 &&
      |    shares <= (9223372036854775807L - noSold) &&
      |    succ.value.toBigInt >= SELF.value.toBigInt + shares.toBigInt * unitErg.toBigInt &&
      |    succ.tokens(1)._2 == SELF.tokens(1)._2 &&
      |    succ.tokens(2)._2 == SELF.tokens(2)._2 - shares &&
      |    succR4 == Coll(closeHeight, unitErg, yesSold, noSold + shares, 0L, carrierErg)
      |  } else false
      |
      |  // Branch 3: Permissionless 0-Sig Winning Claim or Invalid/Zero-Winner Full Refund
      |  val isClaim = if (succCoreOk && mode == 3L && (outcome == 1L || outcome == 2L || outcome == 3L)) {
      |    val shares = getVar[Long](1).getOrElse(0L)
      |    if (shares > 0L) {
      |      val retYes     = succ.tokens(1)._2 - SELF.tokens(1)._2
      |      val retNo      = succ.tokens(2)._2 - SELF.tokens(2)._2
      |      val poolErg    = (yesSold.toBigInt + noSold.toBigInt) * unitErg.toBigInt
      |      val refundMode = outcome == 3L || (outcome == 1L && yesSold == 0L) || (outcome == 2L && noSold == 0L)
      |      val stateSame  = succR4 == st
      |      val availErg   = (SELF.value - carrierErg).toBigInt
      |      if (refundMode) {
      |        val validRet  = (retYes == shares && shares <= yesSold && retNo == 0L) || (retNo == shares && shares <= noSold && retYes == 0L)
      |        val payoutBig = shares.toBigInt * unitErg.toBigInt
      |        stateSame && validRet && payoutBig <= availErg && succ.value >= carrierErg && succ.value.toBigInt >= SELF.value.toBigInt - payoutBig
      |      } else if (outcome == 1L) {
      |        val payoutBig = (shares.toBigInt * poolErg) / yesSold.toBigInt
      |        stateSame && retYes == shares && shares <= yesSold && retNo == 0L && payoutBig <= availErg && succ.value >= carrierErg && succ.value.toBigInt >= SELF.value.toBigInt - payoutBig
      |      } else {
      |        val payoutBig = (shares.toBigInt * poolErg) / noSold.toBigInt
      |        stateSame && retNo == shares && shares <= noSold && retYes == 0L && payoutBig <= availErg && succ.value >= carrierErg && succ.value.toBigInt >= SELF.value.toBigInt - payoutBig
      |      }
      |    } else false
      |  } else false
      |
      |  // Branch 2: Permissionless 0-Sig Oracle Resolution via CONTEXT.dataInputs(0)
      |  val isResolve = if (succCoreOk && mode == 2L && outcome == 0L && HEIGHT.toLong >= closeHeight && CONTEXT.dataInputs.size >= 1) {
      |    val oracle = CONTEXT.dataInputs(0)
      |    val oAuth  = oracle.tokens.size >= 1 && oracle.tokens(0)._1 == oracleNftId && oracle.tokens(0)._2 == 1L
      |    val oRes   = oracle.R4[Long].getOrElse(0L)
      |    val oH     = oracle.R5[Long].getOrElse(-1L)
      |    oAuth &&
      |    (oRes == 1L || oRes == 2L || oRes == 3L) &&
      |    oH >= closeHeight &&
      |    oH <= HEIGHT.toLong &&
      |    succ.value >= SELF.value &&
      |    succ.tokens == SELF.tokens &&
      |    succR4 == Coll(closeHeight, unitErg, yesSold, noSold, oRes, carrierErg)
      |  } else false
      |
      |  sigmaProp(isBuyYes || isBuyNo || isClaim || isResolve)
      |}""".stripMargin

  // =================================================================================================
  // 2. SEALED PARIMUTUEL BET (Anti-Herding Commit-Reveal Blind Pool via AvlTree 0x07)
  // =================================================================================================
  val SealedParimutuelBetScript: String =
    """{
      |  // tokens(0): (blindNftId, 1L)
      |  // R4: AvlTree (0x07 Insert+Update+Remove, key=32B commitHash, val=9B: 1B status || 8B stake)
      |  //     status: 0x00 = SEALED, 0x01 = REVEALED_YES, 0x02 = REVEALED_NO
      |  // R5: Coll(commitEnd, revealEnd, minBet, totalPool, revYes, revNo, outcome, carrierErg)
      |  val hasNft      = SELF.tokens.size == 1 && SELF.tokens(0)._1 == blindNftId && SELF.tokens(0)._2 == 1L
      |  val betTreeOpt  = SELF.R4[AvlTree]
      |  val st          = SELF.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  val shapeOk     = hasNft && betTreeOpt.isDefined && st.size == 8 && OUTPUTS.size >= 1
      |  val commitEnd   = if (shapeOk) st(0) else 0L
      |  val revealEnd   = if (shapeOk) st(1) else 0L
      |  val minBet      = if (shapeOk) st(2) else 0L
      |  val totalPool   = if (shapeOk) st(3) else -1L
      |  val revYes      = if (shapeOk) st(4) else -1L
      |  val revNo       = if (shapeOk) st(5) else -1L
      |  val outcome     = if (shapeOk) st(6) else -1L
      |  val carrierErg  = if (shapeOk) st(7) else 0L
      |  val treeSchemaOk = if (shapeOk) {
      |    val bt = betTreeOpt.get
      |    bt.keyLength == 32 && bt.valueLengthOpt.isDefined && bt.valueLengthOpt.get == 9
      |  } else false
      |  val stateOk =
      |    shapeOk &&
      |    treeSchemaOk &&
      |    commitEnd > 0L &&
      |    revealEnd > commitEnd &&
      |    minBet >= 1000000L &&
      |    totalPool >= 0L &&
      |    revYes >= 0L &&
      |    revNo >= 0L &&
      |    (revYes.toBigInt + revNo.toBigInt) <= totalPool.toBigInt &&
      |    outcome >= 0L && outcome <= 3L &&
      |    carrierErg >= 1000000L &&
      |    SELF.value >= carrierErg
      |
      |  val succ        = OUTPUTS(0)
      |  val succR5      = succ.R5[Coll[Long]].getOrElse(Coll[Long]())
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[AvlTree].isDefined &&
      |    succR5.size == 8 &&
      |    // Application-level storage-rent freshness guard (prevents stale creationHeight griefing)
      |    succ.creationInfo._1 >= HEIGHT - 5 &&
      |    succ.creationInfo._1 <= HEIGHT
      |
      |  val mode = getVar[Long](0).getOrElse(-1L)
      |
      |  // Branch 0: Blind Commit (HEIGHT < commitEnd) — hides YES/NO choice from whales!
      |  val isCommit = if (succCoreOk && mode == 0L && outcome == 0L && HEIGHT.toLong < commitEnd) {
      |    val commitHashV = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |    val stakeV      = getVar[Long](2).getOrElse(0L)
      |    val proof1      = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |    if (stakeV >= minBet && stakeV <= (9223372036854775807L - totalPool) && commitHashV.size == 32) {
      |      val betTree   = betTreeOpt.get
      |      val sealedVal = Coll(0.toByte) ++ longToByteArray(stakeV)
      |      val nextTreeO = betTree.insert(Coll((commitHashV, sealedVal)), proof1)
      |      nextTreeO.isDefined &&
      |      succ.value.toBigInt >= SELF.value.toBigInt + stakeV.toBigInt &&
      |      succ.R4[AvlTree].get == nextTreeO.get &&
      |      succR5 == Coll(commitEnd, revealEnd, minBet, totalPool + stakeV, revYes, revNo, 0L, carrierErg)
      |    } else false
      |  } else false
      |
      |  // Branch 1: Reveal Choice (commitEnd <= HEIGHT < revealEnd) — unrevealed bets forfeit stake to honest winners!
      |  val isReveal = if (succCoreOk && mode == 1L && outcome == 0L && HEIGHT.toLong >= commitEnd && HEIGHT.toLong < revealEnd) {
      |    val stakeV   = getVar[Long](2).getOrElse(0L)
      |    val proof1   = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |    val proof2   = getVar[Coll[Byte]](4).getOrElse(Coll[Byte]())
      |    val sideV    = getVar[Byte](5).getOrElse(0.toByte)
      |    val saltV    = getVar[Coll[Byte]](6).getOrElse(Coll[Byte]())
      |    val payHashV = getVar[Coll[Byte]](7).getOrElse(Coll[Byte]())
      |    if ((sideV == 1.toByte || sideV == 2.toByte) && saltV.size == 32 && payHashV.size == 32 && stakeV >= minBet) {
      |      val betTree     = betTreeOpt.get
      |      val cHash       = blake2b256(Coll(sideV) ++ saltV ++ payHashV)
      |      val expectedOld = Coll(0.toByte) ++ longToByteArray(stakeV)
      |      val newVal      = Coll(sideV) ++ longToByteArray(stakeV)
      |      val oldOpt      = betTree.get(cHash, proof1)
      |      val nextTreeO   = betTree.update(Coll((cHash, newVal)), proof2)
      |      val nextYesBig  = if (sideV == 1.toByte) revYes.toBigInt + stakeV.toBigInt else revYes.toBigInt
      |      val nextNoBig   = if (sideV == 2.toByte) revNo.toBigInt + stakeV.toBigInt else revNo.toBigInt
      |      oldOpt.isDefined && oldOpt.get == expectedOld &&
      |      nextTreeO.isDefined &&
      |      (nextYesBig + nextNoBig) <= totalPool.toBigInt &&
      |      succ.value >= SELF.value &&
      |      succ.R4[AvlTree].get == nextTreeO.get &&
      |      succR5 == Coll(commitEnd, revealEnd, minBet, totalPool, nextYesBig.toLong, nextNoBig.toLong, 0L, carrierErg)
      |    } else false
      |  } else false
      |
      |  // Branch 3: Permissionless Winner Payout (removes commitment from AVL+ so strictly 1 claim; sends to payHashV + R4 == SELF.id!)
      |  val isClaim = if (succCoreOk && mode == 3L && (outcome == 1L || outcome == 2L || outcome == 3L) && OUTPUTS.size >= 2) {
      |    val stakeV   = getVar[Long](2).getOrElse(0L)
      |    val proof1   = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |    val proof2   = getVar[Coll[Byte]](4).getOrElse(Coll[Byte]())
      |    val sideV    = getVar[Byte](5).getOrElse(0.toByte)
      |    val saltV    = getVar[Coll[Byte]](6).getOrElse(Coll[Byte]())
      |    val payHashV = getVar[Coll[Byte]](7).getOrElse(Coll[Byte]())
      |    if ((sideV == 1.toByte || sideV == 2.toByte) && saltV.size == 32 && payHashV.size == 32 && stakeV >= minBet) {
      |      val betTree     = betTreeOpt.get
      |      val cHash       = blake2b256(Coll(sideV) ++ saltV ++ payHashV)
      |      val expectedVal = Coll(sideV) ++ longToByteArray(stakeV)
      |      val valOpt      = betTree.get(cHash, proof1)
      |      val nextTreeO   = betTree.remove(Coll(cHash), proof2)
      |      val payOut      = OUTPUTS(1)
      |      val refundMode  = outcome == 3L || (outcome == 1L && revYes == 0L) || (outcome == 2L && revNo == 0L)
      |      val sideMatches = refundMode || (outcome == 1L && sideV == 1.toByte) || (outcome == 2L && sideV == 2.toByte)
      |      val winDenom    = if (outcome == 1L) revYes else revNo
      |      val payoutBig =
      |        if (refundMode) stakeV.toBigInt
      |        else if (winDenom > 0L) (stakeV.toBigInt * totalPool.toBigInt) / winDenom.toBigInt
      |        else 0.toBigInt
      |      val availErg = (SELF.value - carrierErg).toBigInt
      |      valOpt.isDefined && valOpt.get == expectedVal &&
      |      nextTreeO.isDefined && sideMatches &&
      |      payoutBig > 0.toBigInt && payoutBig <= availErg &&
      |      succ.value >= carrierErg &&
      |      succ.value.toBigInt >= SELF.value.toBigInt - payoutBig &&
      |      succ.R4[AvlTree].get == nextTreeO.get &&
      |      succR5 == st &&
      |      blake2b256(payOut.propositionBytes) == payHashV &&
      |      payOut.value.toBigInt >= payoutBig &&
      |      payOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |    } else false
      |  } else false
      |
      |  // Branch 2: Permissionless 0-Sig Oracle Resolution (HEIGHT >= revealEnd)
      |  val isResolve = if (succCoreOk && mode == 2L && outcome == 0L && HEIGHT.toLong >= revealEnd && CONTEXT.dataInputs.size >= 1) {
      |    val oracle  = CONTEXT.dataInputs(0)
      |    val oAuth   = oracle.tokens.size >= 1 && oracle.tokens(0)._1 == oracleNftId && oracle.tokens(0)._2 == 1L
      |    val oRes    = oracle.R4[Long].getOrElse(0L)
      |    val oH      = oracle.R5[Long].getOrElse(-1L)
      |    oAuth &&
      |    (oRes == 1L || oRes == 2L || oRes == 3L) &&
      |    oH >= revealEnd &&
      |    oH <= HEIGHT.toLong &&
      |    succ.value >= SELF.value &&
      |    succ.R4[AvlTree].get == betTreeOpt.get &&
      |    succR5 == Coll(commitEnd, revealEnd, minBet, totalPool, revYes, revNo, oRes, carrierErg)
      |  } else false
      |
      |  sigmaProp(isCommit || isReveal || isClaim || isResolve)
      |}""".stripMargin

  def binaryEnv(
      marketNftId: Array[Byte],
      yesTokenId: Array[Byte],
      noTokenId: Array[Byte],
      oracleNftId: Array[Byte]
  ): ScriptEnv =
    Map(
      "marketNftId" -> CAnyValue(marketNftId.toColl),
      "yesTokenId"  -> CAnyValue(yesTokenId.toColl),
      "noTokenId"   -> CAnyValue(noTokenId.toColl),
      "oracleNftId" -> CAnyValue(oracleNftId.toColl)
    )

  def blindEnv(blindNftId: Array[Byte], oracleNftId: Array[Byte]): ScriptEnv =
    Map(
      "blindNftId"  -> CAnyValue(blindNftId.toColl),
      "oracleNftId" -> CAnyValue(oracleNftId.toColl)
    )
}
