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

  def compileV6(source: String, env: ScriptEnv = Map.empty): (ErgoTree, Array[Byte]) = {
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
      |  val st           = SELF.R4[Coll[Long]].get
      |  val stateOk      = toksOk && st.size == 6 && OUTPUTS.size >= 1
      |  val closeHeight  = st(0)
      |  val unitErg      = st(1)
      |  val yesSold      = st(2)
      |  val noSold       = st(3)
      |  val outcome      = st(4)
      |  val carrierErg   = st(5)
      |
      |  val succ         = OUTPUTS(0)
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens.size == 3 &&
      |    succ.tokens(0) == SELF.tokens(0) &&
      |    succ.tokens(1)._1 == yesTokenId &&
      |    succ.tokens(2)._1 == noTokenId &&
      |    succ.R4[Coll[Long]].isDefined
      |
      |  val mode   = getVar[Long](0).getOrElse(-1L)
      |  val shares = getVar[Long](1).getOrElse(0L)
      |
      |  // Branch 0: Buy YES shares (OPEN && HEIGHT < closeHeight)
      |  val isBuyYes =
      |    succCoreOk && mode == 0L && outcome == 0L && HEIGHT < closeHeight &&
      |    shares > 0L && shares < SELF.tokens(1)._2 &&
      |    succ.value >= SELF.value + shares * unitErg &&
      |    succ.tokens(1)._2 == SELF.tokens(1)._2 - shares &&
      |    succ.tokens(2)._2 == SELF.tokens(2)._2 &&
      |    succ.R4[Coll[Long]].get == Coll(closeHeight, unitErg, yesSold + shares, noSold, 0L, carrierErg)
      |
      |  // Branch 1: Buy NO shares (OPEN && HEIGHT < closeHeight)
      |  val isBuyNo =
      |    succCoreOk && mode == 1L && outcome == 0L && HEIGHT < closeHeight &&
      |    shares > 0L && shares < SELF.tokens(2)._2 &&
      |    succ.value >= SELF.value + shares * unitErg &&
      |    succ.tokens(1)._2 == SELF.tokens(1)._2 &&
      |    succ.tokens(2)._2 == SELF.tokens(2)._2 - shares &&
      |    succ.R4[Coll[Long]].get == Coll(closeHeight, unitErg, yesSold, noSold + shares, 0L, carrierErg)
      |
      |  // Branch 2: Permissionless 0-Sig Oracle Resolution via CONTEXT.dataInputs(0)
      |  val isResolve = if (succCoreOk && mode == 2L && outcome == 0L && HEIGHT >= closeHeight && CONTEXT.dataInputs.size >= 1) {
      |    val oracle = CONTEXT.dataInputs(0)
      |    val oAuth  = oracle.tokens.size >= 1 && oracle.tokens(0)._1 == oracleNftId && oracle.tokens(0)._2 == 1L
      |    val oRes   = oracle.R4[Long].getOrElse(0L)
      |    val oH     = oracle.R5[Long].getOrElse(0L)
      |    oAuth &&
      |    (oRes == 1L || oRes == 2L || oRes == 3L) &&
      |    oH >= closeHeight &&
      |    succ.value >= SELF.value &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[Coll[Long]].get == Coll(closeHeight, unitErg, yesSold, noSold, oRes, carrierErg)
      |  } else false
      |
      |  // Branch 3: Permissionless 0-Sig Winning Claim or Invalid/Zero-Winner Full Refund
      |  val isClaim = if (succCoreOk && mode == 3L && outcome != 0L && shares > 0L) {
      |    val retYes   = succ.tokens(1)._2 - SELF.tokens(1)._2
      |    val retNo    = succ.tokens(2)._2 - SELF.tokens(2)._2
      |    val poolErg  = (yesSold.toBigInt + noSold.toBigInt) * unitErg.toBigInt
      |    val refundMode = outcome == 3L || (outcome == 1L && yesSold == 0L) || (outcome == 2L && noSold == 0L)
      |    val stateSame  = succ.R4[Coll[Long]].get == st
      |    if (refundMode) {
      |      val validRet = (retYes == shares && retNo == 0L) || (retNo == shares && retYes == 0L)
      |      val payout   = shares * unitErg
      |      stateSame && validRet && succ.value >= carrierErg && succ.value >= SELF.value - payout
      |    } else if (outcome == 1L) {
      |      val payout = (shares.toBigInt * poolErg / yesSold.toBigInt).toLong
      |      stateSame && retYes == shares && retNo == 0L && succ.value >= carrierErg && succ.value >= SELF.value - payout
      |    } else {
      |      val payout = (shares.toBigInt * poolErg / noSold.toBigInt).toLong
      |      stateSame && retNo == shares && retYes == 0L && succ.value >= carrierErg && succ.value >= SELF.value - payout
      |    }
      |  } else false
      |
      |  sigmaProp(isBuyYes || isBuyNo || isResolve || isClaim)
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
      |  val hasNft      = SELF.tokens.size > 0 && SELF.tokens(0)._1 == blindNftId && SELF.tokens(0)._2 == 1L
      |  val betTree     = SELF.R4[AvlTree].get
      |  val st          = SELF.R5[Coll[Long]].get
      |  val stateOk     = hasNft && st.size == 8 && OUTPUTS.size >= 1
      |  val commitEnd   = st(0)
      |  val revealEnd   = st(1)
      |  val minBet      = st(2)
      |  val totalPool   = st(3)
      |  val revYes      = st(4)
      |  val revNo       = st(5)
      |  val outcome     = st(6)
      |  val carrierErg  = st(7)
      |
      |  val succ        = OUTPUTS(0)
      |  val succCoreOk =
      |    stateOk &&
      |    succ.propositionBytes == SELF.propositionBytes &&
      |    succ.tokens == SELF.tokens &&
      |    succ.R4[AvlTree].isDefined &&
      |    succ.R5[Coll[Long]].isDefined
      |
      |  val mode        = getVar[Long](0).getOrElse(-1L)
      |  val commitHashV = getVar[Coll[Byte]](1).getOrElse(Coll[Byte]())
      |  val stakeV      = getVar[Long](2).getOrElse(0L)
      |  val proof1      = getVar[Coll[Byte]](3).getOrElse(Coll[Byte]())
      |  val proof2      = getVar[Coll[Byte]](4).getOrElse(Coll[Byte]())
      |  val sideV       = getVar[Byte](5).getOrElse(0.toByte)
      |  val saltV       = getVar[Coll[Byte]](6).getOrElse(Coll[Byte]())
      |  val payHashV    = getVar[Coll[Byte]](7).getOrElse(Coll[Byte]())
      |
      |  // Branch 0: Blind Commit (HEIGHT < commitEnd) — hides YES/NO choice from whales!
      |  val isCommit = if (succCoreOk && mode == 0L && outcome == 0L && HEIGHT < commitEnd && stakeV >= minBet && commitHashV.size == 32) {
      |    val sealedVal = Coll(0.toByte) ++ longToByteArray(stakeV)
      |    val nextTreeO = betTree.insert(Coll((commitHashV, sealedVal)), proof1)
      |    nextTreeO.isDefined &&
      |    succ.value >= SELF.value + stakeV &&
      |    succ.R4[AvlTree].get == nextTreeO.get &&
      |    succ.R5[Coll[Long]].get == Coll(commitEnd, revealEnd, minBet, totalPool + stakeV, revYes, revNo, 0L, carrierErg)
      |  } else false
      |
      |  // Branch 1: Reveal Choice (commitEnd <= HEIGHT < revealEnd) — unrevealed bets forfeit stake to honest winners!
      |  val isReveal = if (succCoreOk && mode == 1L && outcome == 0L && HEIGHT >= commitEnd && HEIGHT < revealEnd &&
      |                     (sideV == 1.toByte || sideV == 2.toByte) && saltV.size == 32 && payHashV.size == 32 && stakeV >= minBet) {
      |    val cHash       = blake2b256(Coll(sideV) ++ saltV ++ payHashV)
      |    val expectedOld = Coll(0.toByte) ++ longToByteArray(stakeV)
      |    val newVal      = Coll(sideV) ++ longToByteArray(stakeV)
      |    val oldOpt      = betTree.get(cHash, proof1)
      |    val nextTreeO   = betTree.update(Coll((cHash, newVal)), proof2)
      |    val nextYes     = if (sideV == 1.toByte) revYes + stakeV else revYes
      |    val nextNo      = if (sideV == 2.toByte) revNo + stakeV else revNo
      |    oldOpt.isDefined && oldOpt.get == expectedOld &&
      |    nextTreeO.isDefined &&
      |    succ.value >= SELF.value &&
      |    succ.R4[AvlTree].get == nextTreeO.get &&
      |    succ.R5[Coll[Long]].get == Coll(commitEnd, revealEnd, minBet, totalPool, nextYes, nextNo, 0L, carrierErg)
      |  } else false
      |
      |  // Branch 2: Permissionless 0-Sig Oracle Resolution (HEIGHT >= revealEnd)
      |  val isResolve = if (succCoreOk && mode == 2L && outcome == 0L && HEIGHT >= revealEnd && CONTEXT.dataInputs.size >= 1) {
      |    val oracle = CONTEXT.dataInputs(0)
      |    val oAuth  = oracle.tokens.size >= 1 && oracle.tokens(0)._1 == oracleNftId && oracle.tokens(0)._2 == 1L
      |    val oRes   = oracle.R4[Long].getOrElse(0L)
      |    val oH     = oracle.R5[Long].getOrElse(0L)
      |    oAuth &&
      |    (oRes == 1L || oRes == 2L || oRes == 3L) &&
      |    oH >= revealEnd &&
      |    succ.value >= SELF.value &&
      |    succ.R4[AvlTree].get == betTree &&
      |    succ.R5[Coll[Long]].get == Coll(commitEnd, revealEnd, minBet, totalPool, revYes, revNo, oRes, carrierErg)
      |  } else false
      |
      |  // Branch 3: Permissionless Winner Payout (removes commitment from AVL+ so strictly 1 claim; sends to payHashV + R4 == SELF.id!)
      |  val isClaim = if (succCoreOk && mode == 3L && outcome != 0L && OUTPUTS.size >= 2 &&
      |                    (sideV == 1.toByte || sideV == 2.toByte) && saltV.size == 32 && payHashV.size == 32 && stakeV >= minBet) {
      |    val cHash       = blake2b256(Coll(sideV) ++ saltV ++ payHashV)
      |    val expectedVal = Coll(sideV) ++ longToByteArray(stakeV)
      |    val valOpt      = betTree.get(cHash, proof1)
      |    val nextTreeO   = betTree.remove(Coll(cHash), proof2)
      |    val payOut      = OUTPUTS(1)
      |    val refundMode  = outcome == 3L || (outcome == 1L && revYes == 0L) || (outcome == 2L && revNo == 0L)
      |    val sideMatches = refundMode || (outcome == 1L && sideV == 1.toByte) || (outcome == 2L && sideV == 2.toByte)
      |    val winDenom    = if (outcome == 1L) revYes else revNo
      |    val payout =
      |      if (refundMode) stakeV
      |      else if (winDenom > 0L) (stakeV.toBigInt * totalPool.toBigInt / winDenom.toBigInt).toLong
      |      else 0L
      |    valOpt.isDefined && valOpt.get == expectedVal &&
      |    nextTreeO.isDefined && sideMatches && payout > 0L &&
      |    succ.value >= carrierErg &&
      |    succ.value >= SELF.value - payout &&
      |    succ.R4[AvlTree].get == nextTreeO.get &&
      |    succ.R5[Coll[Long]].get == st &&
      |    blake2b256(payOut.propositionBytes) == payHashV &&
      |    payOut.value >= payout &&
      |    payOut.R4[Coll[Byte]].getOrElse(Coll[Byte]()) == SELF.id
      |  } else false
      |
      |  sigmaProp(isCommit || isReveal || isResolve || isClaim)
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
