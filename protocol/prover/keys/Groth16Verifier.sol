
// SPDX-License-Identifier: MIT

pragma solidity ^0.8.25;

/// @title Groth16 verifier template.
/// @notice Supports verifying Groth16 proofs over BLS12-381 using EIP-2537 precompiles.
/// @dev Requires solc >= 0.8.25 (or >= 0.8.24 with --evm-version cancun) for mcopy,
/// and EIP-2537 precompiles (Pectra/Prague) at runtime.
contract Verifier {

    /// Some of the provided public input values are larger than the field modulus.
    /// @dev Public input elements are not automatically reduced, as this is can be
    /// a dangerous source of bugs.
    error PublicInputNotInField();

    /// The proof is invalid.
    /// @dev This can mean that provided Groth16 proof points are not on their
    /// curves, that pairing equation fails, or that the proof is not for the
    /// provided public input.
    error ProofInvalid();
    /// The commitment is invalid
    /// @dev This can mean that provided commitment points and/or proof of knowledge are not on their
    /// curves, that pairing equation fails, or that the commitment and/or proof of knowledge is not for the
    /// commitment key.
    error CommitmentInvalid();

    // Addresses of precompiles
    uint256 constant PRECOMPILE_MODEXP = 0x05;
    uint256 constant PRECOMPILE_BLS12_G1ADD = 0x0b;
    uint256 constant PRECOMPILE_BLS12_G1MSM = 0x0c;
    uint256 constant PRECOMPILE_BLS12_PAIR = 0x0f;

    // BLS12-381 scalar field Fr order R.
    uint256 constant R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    // Groth16 alpha point in G1
    uint256 constant ALPHA_X_HI = 17409034569610191143465980487645633754;
    uint256 constant ALPHA_X_LO = 52966963652923230653206095406560497643329606826471051966153041083678597808177;
    uint256 constant ALPHA_Y_HI = 12475480165505084267362882717307748705;
    uint256 constant ALPHA_Y_LO = 24433194361948818682857316085417717313605842084436889863964000555589989275383;

    // Groth16 beta point in G2 (negated)
    uint256 constant BETA_NEG_X_0_HI = 25117283053520208299186821143908774728;
    uint256 constant BETA_NEG_X_0_LO = 108503417043504077332393064389617274454514907873811177398714287441462700966703;
    uint256 constant BETA_NEG_X_1_HI = 22974469605417144979367331838648208168;
    uint256 constant BETA_NEG_X_1_LO = 84841342124278870175420741526807602768921093516807334093516470140884407885159;
    uint256 constant BETA_NEG_Y_0_HI = 8414633597210434980360581901282664757;
    uint256 constant BETA_NEG_Y_0_LO = 42186043644426485269328624901305465676035967594922863647806762346390754205647;
    uint256 constant BETA_NEG_Y_1_HI = 21431761017477852917258606893824861932;
    uint256 constant BETA_NEG_Y_1_LO = 88162116838422921212911747859193002233591203051753910785254517560792418239933;

    // Groth16 gamma point in G2 (negated)
    uint256 constant GAMMA_NEG_X_0_HI = 15625674826913196085557367292326794394;
    uint256 constant GAMMA_NEG_X_0_LO = 57104052829023077580695921606823386862036201941171273990579560014530874714918;
    uint256 constant GAMMA_NEG_X_1_HI = 26685743381804264882282180168410175550;
    uint256 constant GAMMA_NEG_X_1_LO = 37517290483812890708643052536456767952463503721980963744682599842144066681738;
    uint256 constant GAMMA_NEG_Y_0_HI = 31311634283863170877778151470540167779;
    uint256 constant GAMMA_NEG_Y_0_LO = 28297675885747476730474749817759893651157502835517494991042282200883220231506;
    uint256 constant GAMMA_NEG_Y_1_HI = 10897805780265977017651930203233284016;
    uint256 constant GAMMA_NEG_Y_1_LO = 72407995922969289570477179274399182974982128808166932596667413551650368869103;

    // Groth16 delta point in G2 (negated)
    uint256 constant DELTA_NEG_X_0_HI = 17524536026343642819877831396241243821;
    uint256 constant DELTA_NEG_X_0_LO = 111146728289270022887477691360574752844076121261082710073497833822678644261520;
    uint256 constant DELTA_NEG_X_1_HI = 15799644356418239961692359814574092992;
    uint256 constant DELTA_NEG_X_1_LO = 107038705001989277154199298531167983594750176944973042274323811044315963668004;
    uint256 constant DELTA_NEG_Y_0_HI = 12479929844949574492821268272584480362;
    uint256 constant DELTA_NEG_Y_0_LO = 70175449166585069165147228755649892963866429024897884290102676788671749423670;
    uint256 constant DELTA_NEG_Y_1_HI = 9917408838621556622212224947342096835;
    uint256 constant DELTA_NEG_Y_1_LO = 30104177715241569914250685005561028435482166985998469106228520797349674748070;
    // Pedersen G point in G2
    uint256 constant PEDERSEN_G_X_0_HI = 30554705640461415693164641800160753005;
    uint256 constant PEDERSEN_G_X_0_LO = 45533142288466340098655793243058632659223603708499828921138744747618540224542;
    uint256 constant PEDERSEN_G_X_1_HI = 11916730652002317875791240291168891081;
    uint256 constant PEDERSEN_G_X_1_LO = 12715884184958103973304667191986646289692415176184068761507258967100614456770;
    uint256 constant PEDERSEN_G_Y_0_HI = 21683297704961014160442998753846094868;
    uint256 constant PEDERSEN_G_Y_0_LO = 58485572213663491831130184241172215884467129321158529757641509312534380826608;
    uint256 constant PEDERSEN_G_Y_1_HI = 18849255609279244674501016688774856405;
    uint256 constant PEDERSEN_G_Y_1_LO = 17011649926485929319449019086892844246256094598802155171469936391732381346221;

    // Pedersen GSigmaNeg point in G2
    uint256 constant PEDERSEN_GSIGMANEG_X_0_HI = 27087861185372052613275605268276698453;
    uint256 constant PEDERSEN_GSIGMANEG_X_0_LO = 12001289766965971107661759168239812770544972994951162199122582114905168664851;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_HI = 11950803914966166796798041706381451824;
    uint256 constant PEDERSEN_GSIGMANEG_X_1_LO = 35706707557972828011463664949569970887060657336371209817797187757781027092247;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_HI = 28022988322198623604844345408872182726;
    uint256 constant PEDERSEN_GSIGMANEG_Y_0_LO = 15223512307049772576909247646169451392812464549447141529941184930852634454824;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_HI = 32995388204026830410190084979060974529;
    uint256 constant PEDERSEN_GSIGMANEG_Y_1_LO = 86395705952465180514171307160089871562174729222891713891067667171159606193210;

    // Constant and public input points
    uint256 constant CONSTANT_X_HI = 3495924964221167581440308408160654254;
    uint256 constant CONSTANT_X_LO = 95922959427626226465009849366351614480507002593973991528704842812407849102379;
    uint256 constant CONSTANT_Y_HI = 28345203082964299073916484454195089534;
    uint256 constant CONSTANT_Y_LO = 96396093650301254391259593631698618797991298750633438361251052319697622880404;
    uint256 constant PUB_0_X_HI = 23577100812500391260941795448883839163;
    uint256 constant PUB_0_X_LO = 53060523240290103534578140349149254033090867852076164524813515693859905686109;
    uint256 constant PUB_0_Y_HI = 32418195859427632891084301634400262799;
    uint256 constant PUB_0_Y_LO = 41111432335137195253027520551619800494502440949816765241246816614611761940951;
    uint256 constant PUB_1_X_HI = 28330339212893224532603697574507545483;
    uint256 constant PUB_1_X_LO = 16527533136561892867968978527113185447901094796802372729811137346192631679736;
    uint256 constant PUB_1_Y_HI = 33791275122497842959387967160143527849;
    uint256 constant PUB_1_Y_LO = 76063600917894346392711171415288721856911735042220498700712198890735750512754;
    uint256 constant PUB_2_X_HI = 4108609222462833674748765871991938808;
    uint256 constant PUB_2_X_LO = 74476500742412469658731452956983219133943859734036809268558935391700558700577;
    uint256 constant PUB_2_Y_HI = 18158037963996530512930838209480470122;
    uint256 constant PUB_2_Y_LO = 54748269532980909786935971144320233722826421942801451447524663175447320947148;
    uint256 constant PUB_3_X_HI = 9287548005890067446394291224996274713;
    uint256 constant PUB_3_X_LO = 34881346020594891660883699058105321326975459481615135740441260442098393562180;
    uint256 constant PUB_3_Y_HI = 30521206419589654139877911396731750501;
    uint256 constant PUB_3_Y_LO = 110627448874812912725595087237070356399320931797021536577751313830917427529936;
    uint256 constant PUB_4_X_HI = 25854938333612853375805949820483349447;
    uint256 constant PUB_4_X_LO = 65257492781554934254740602947385854182927724166403403671761080385112794337158;
    uint256 constant PUB_4_Y_HI = 6581912959139456361499630947467397653;
    uint256 constant PUB_4_Y_LO = 17892483200283065832595613345612056014165153471616327690083770109795360453980;
    uint256 constant PUB_5_X_HI = 11808610875047474741638212335972473344;
    uint256 constant PUB_5_X_LO = 56423253943917056133363888020951652596619511416260122900428027769010415606939;
    uint256 constant PUB_5_Y_HI = 33193643290044752747607601840554125589;
    uint256 constant PUB_5_Y_LO = 34330974471183130024090011298407944339460814581108654183638763590488483410166;
    uint256 constant PUB_6_X_HI = 13131611480247735602590422638374505515;
    uint256 constant PUB_6_X_LO = 29737856854921445939282788697678267254311411537614575496222638397176343779087;
    uint256 constant PUB_6_Y_HI = 12987247296036783803213231972548322498;
    uint256 constant PUB_6_Y_LO = 74430802316284818617552642174236283266944983599953281420336111103305591273824;
    uint256 constant PUB_7_X_HI = 29022963105327898108464425366195827773;
    uint256 constant PUB_7_X_LO = 101829915764732954892849046601219462214061078985955610211293594177895997049763;
    uint256 constant PUB_7_Y_HI = 17742902955761249161773294205525544270;
    uint256 constant PUB_7_Y_LO = 11760420421567119010960352598559309006745271872774163857933048148943675778234;
    uint256 constant PUB_8_X_HI = 25491352566427606546381597728626543620;
    uint256 constant PUB_8_X_LO = 697672200519598806055221314933912171084530212761572722005714472412475702447;
    uint256 constant PUB_8_Y_HI = 505840367114151626855715825016485695;
    uint256 constant PUB_8_Y_LO = 68723502443657357124747168661642906054169719777485264357952707211829281347122;
    uint256 constant PUB_9_X_HI = 3328003445548861141094946331357525482;
    uint256 constant PUB_9_X_LO = 91181987787484748723704429973903224663455448807467770781649685423734467677045;
    uint256 constant PUB_9_Y_HI = 5300623948547511046145670795464752459;
    uint256 constant PUB_9_Y_LO = 80455967939071231547563930028211374433697744865208267702792501525247182649323;
    uint256 constant PUB_10_X_HI = 32498394549630347073335927827730293676;
    uint256 constant PUB_10_X_LO = 40164513601711677332089121726928087280570936712126708895616498217823707156388;
    uint256 constant PUB_10_Y_HI = 15863204746713134685412867664137293469;
    uint256 constant PUB_10_Y_LO = 86417274660614679218678126379228916632720570567756448920145610940734576473017;
    uint256 constant PUB_11_X_HI = 1627235663481571024472761215126878662;
    uint256 constant PUB_11_X_LO = 105008110543151093890348436195037204294136495247087162594247623818166521396213;
    uint256 constant PUB_11_Y_HI = 14337113007577067279588839493887728255;
    uint256 constant PUB_11_Y_LO = 4031717898718112152016666141391577692217626227951888227626301321078622515111;
    uint256 constant PUB_12_X_HI = 17823407090870215872145692772349742295;
    uint256 constant PUB_12_X_LO = 54388150729105760677806946837889027810163482103410992218056727156646335560074;
    uint256 constant PUB_12_Y_HI = 20120688946582794946172847553530886918;
    uint256 constant PUB_12_Y_LO = 88452268466377663654580502147777747155472016376059436169351004116912474943494;
    uint256 constant PUB_13_X_HI = 30972131354273424109911526746455515253;
    uint256 constant PUB_13_X_LO = 108045272448074595183330492028761818836853221160352433206029552233324806228393;
    uint256 constant PUB_13_Y_HI = 8557903638581742175802781657062817424;
    uint256 constant PUB_13_Y_LO = 47945573954166167387186020140505543908457650156027933650791963835920113052596;
    uint256 constant PUB_14_X_HI = 30729307506401669964403257510980146897;
    uint256 constant PUB_14_X_LO = 80291429344546093168567091241427744196351045048145746500971467452852291822380;
    uint256 constant PUB_14_Y_HI = 33753005926420464618258643714198684946;
    uint256 constant PUB_14_Y_LO = 62354691154035202924392525802007951497716831213795665814541432645792070402613;
    uint256 constant PUB_15_X_HI = 34182142388493906988140193393063739355;
    uint256 constant PUB_15_X_LO = 5862745426388486683972922365778962903626304020123755007439485512671506091887;
    uint256 constant PUB_15_Y_HI = 18722373978293837895683288581426464134;
    uint256 constant PUB_15_Y_LO = 40912706503797036157184758761500425247984339639062436549352198574347300178741;
    uint256 constant PUB_16_X_HI = 23799180142571224659204462952659275044;
    uint256 constant PUB_16_X_LO = 107102443352283102580791732720596573690403232004980312132494127696609150786791;
    uint256 constant PUB_16_Y_HI = 31294875452494703212653018906761572060;
    uint256 constant PUB_16_Y_LO = 89639784251292690103670384096911018276741751738883546267728048803582077077007;
    uint256 constant PUB_17_X_HI = 28365561588413366672213258563643260226;
    uint256 constant PUB_17_X_LO = 104880880900566883180035251353119774697560416602834527964016188761571400425139;
    uint256 constant PUB_17_Y_HI = 27966410319816338324869539939294526345;
    uint256 constant PUB_17_Y_LO = 84589708693100158415371404971232825952978999971093317554383446682826393169320;

    /// Compute the public input linear combination.
    /// @notice Uses BLS12-381 G1 MSM precompile (EIP-2537) for efficient computation.
    /// @notice Computes the multi-scalar-multiplication of the public input
    /// elements and the verification key including the constant term.
    /// @param input The public inputs. These are elements of the scalar field Fr.
    /// @param publicCommitments public inputs generated from pedersen commitments.
    /// @param commitments The Pedersen commitments from the proof (padded to 128 bytes each).
    /// @return x_hi The high part of the X coordinate of the resulting G1 point.
    /// @return x_lo The low part of the X coordinate.
    /// @return y_hi The high part of the Y coordinate.
    /// @return y_lo The low part of the Y coordinate.
    function publicInputMSM(
        uint256[17] calldata input,
        uint256[1] memory publicCommitments,
        uint256[4] memory commitments
    )
    internal view returns (uint256 x_hi, uint256 x_lo, uint256 y_hi, uint256 y_lo) {
        // The addition buffer holds the fixed point followed by the result of the MSM.
        bool success = true;
        assembly ("memory-safe") {
            let f := mload(0x40)
            mstore(f, CONSTANT_X_HI)
            mstore(add(f, 0x20), CONSTANT_X_LO)
            mstore(add(f, 0x40), CONSTANT_Y_HI)
            mstore(add(f, 0x60), CONSTANT_Y_LO)
            let terms := add(f, 0x80)
            let s
            // Element 0: PUB_0
            mstore(add(terms, 0x0), PUB_0_X_HI)
            mstore(add(terms, 0x20), PUB_0_X_LO)
            mstore(add(terms, 0x40), PUB_0_Y_HI)
            mstore(add(terms, 0x60), PUB_0_Y_LO)
            s := calldataload(input)
            mstore(add(terms, 0x80), s)
            success := and(success, lt(s, R))
            // Element 1: PUB_1
            mstore(add(terms, 0xa0), PUB_1_X_HI)
            mstore(add(terms, 0xc0), PUB_1_X_LO)
            mstore(add(terms, 0xe0), PUB_1_Y_HI)
            mstore(add(terms, 0x100), PUB_1_Y_LO)
            s := calldataload(add(input, 0x20))
            mstore(add(terms, 0x120), s)
            success := and(success, lt(s, R))
            // Element 2: PUB_2
            mstore(add(terms, 0x140), PUB_2_X_HI)
            mstore(add(terms, 0x160), PUB_2_X_LO)
            mstore(add(terms, 0x180), PUB_2_Y_HI)
            mstore(add(terms, 0x1a0), PUB_2_Y_LO)
            s := calldataload(add(input, 0x40))
            mstore(add(terms, 0x1c0), s)
            success := and(success, lt(s, R))
            // Element 3: PUB_3
            mstore(add(terms, 0x1e0), PUB_3_X_HI)
            mstore(add(terms, 0x200), PUB_3_X_LO)
            mstore(add(terms, 0x220), PUB_3_Y_HI)
            mstore(add(terms, 0x240), PUB_3_Y_LO)
            s := calldataload(add(input, 0x60))
            mstore(add(terms, 0x260), s)
            success := and(success, lt(s, R))
            // Element 4: PUB_4
            mstore(add(terms, 0x280), PUB_4_X_HI)
            mstore(add(terms, 0x2a0), PUB_4_X_LO)
            mstore(add(terms, 0x2c0), PUB_4_Y_HI)
            mstore(add(terms, 0x2e0), PUB_4_Y_LO)
            s := calldataload(add(input, 0x80))
            mstore(add(terms, 0x300), s)
            success := and(success, lt(s, R))
            // Element 5: PUB_5
            mstore(add(terms, 0x320), PUB_5_X_HI)
            mstore(add(terms, 0x340), PUB_5_X_LO)
            mstore(add(terms, 0x360), PUB_5_Y_HI)
            mstore(add(terms, 0x380), PUB_5_Y_LO)
            s := calldataload(add(input, 0xa0))
            mstore(add(terms, 0x3a0), s)
            success := and(success, lt(s, R))
            // Element 6: PUB_6
            mstore(add(terms, 0x3c0), PUB_6_X_HI)
            mstore(add(terms, 0x3e0), PUB_6_X_LO)
            mstore(add(terms, 0x400), PUB_6_Y_HI)
            mstore(add(terms, 0x420), PUB_6_Y_LO)
            s := calldataload(add(input, 0xc0))
            mstore(add(terms, 0x440), s)
            success := and(success, lt(s, R))
            // Element 7: PUB_7
            mstore(add(terms, 0x460), PUB_7_X_HI)
            mstore(add(terms, 0x480), PUB_7_X_LO)
            mstore(add(terms, 0x4a0), PUB_7_Y_HI)
            mstore(add(terms, 0x4c0), PUB_7_Y_LO)
            s := calldataload(add(input, 0xe0))
            mstore(add(terms, 0x4e0), s)
            success := and(success, lt(s, R))
            // Element 8: PUB_8
            mstore(add(terms, 0x500), PUB_8_X_HI)
            mstore(add(terms, 0x520), PUB_8_X_LO)
            mstore(add(terms, 0x540), PUB_8_Y_HI)
            mstore(add(terms, 0x560), PUB_8_Y_LO)
            s := calldataload(add(input, 0x100))
            mstore(add(terms, 0x580), s)
            success := and(success, lt(s, R))
            // Element 9: PUB_9
            mstore(add(terms, 0x5a0), PUB_9_X_HI)
            mstore(add(terms, 0x5c0), PUB_9_X_LO)
            mstore(add(terms, 0x5e0), PUB_9_Y_HI)
            mstore(add(terms, 0x600), PUB_9_Y_LO)
            s := calldataload(add(input, 0x120))
            mstore(add(terms, 0x620), s)
            success := and(success, lt(s, R))
            // Element 10: PUB_10
            mstore(add(terms, 0x640), PUB_10_X_HI)
            mstore(add(terms, 0x660), PUB_10_X_LO)
            mstore(add(terms, 0x680), PUB_10_Y_HI)
            mstore(add(terms, 0x6a0), PUB_10_Y_LO)
            s := calldataload(add(input, 0x140))
            mstore(add(terms, 0x6c0), s)
            success := and(success, lt(s, R))
            // Element 11: PUB_11
            mstore(add(terms, 0x6e0), PUB_11_X_HI)
            mstore(add(terms, 0x700), PUB_11_X_LO)
            mstore(add(terms, 0x720), PUB_11_Y_HI)
            mstore(add(terms, 0x740), PUB_11_Y_LO)
            s := calldataload(add(input, 0x160))
            mstore(add(terms, 0x760), s)
            success := and(success, lt(s, R))
            // Element 12: PUB_12
            mstore(add(terms, 0x780), PUB_12_X_HI)
            mstore(add(terms, 0x7a0), PUB_12_X_LO)
            mstore(add(terms, 0x7c0), PUB_12_Y_HI)
            mstore(add(terms, 0x7e0), PUB_12_Y_LO)
            s := calldataload(add(input, 0x180))
            mstore(add(terms, 0x800), s)
            success := and(success, lt(s, R))
            // Element 13: PUB_13
            mstore(add(terms, 0x820), PUB_13_X_HI)
            mstore(add(terms, 0x840), PUB_13_X_LO)
            mstore(add(terms, 0x860), PUB_13_Y_HI)
            mstore(add(terms, 0x880), PUB_13_Y_LO)
            s := calldataload(add(input, 0x1a0))
            mstore(add(terms, 0x8a0), s)
            success := and(success, lt(s, R))
            // Element 14: PUB_14
            mstore(add(terms, 0x8c0), PUB_14_X_HI)
            mstore(add(terms, 0x8e0), PUB_14_X_LO)
            mstore(add(terms, 0x900), PUB_14_Y_HI)
            mstore(add(terms, 0x920), PUB_14_Y_LO)
            s := calldataload(add(input, 0x1c0))
            mstore(add(terms, 0x940), s)
            success := and(success, lt(s, R))
            // Element 15: PUB_15
            mstore(add(terms, 0x960), PUB_15_X_HI)
            mstore(add(terms, 0x980), PUB_15_X_LO)
            mstore(add(terms, 0x9a0), PUB_15_Y_HI)
            mstore(add(terms, 0x9c0), PUB_15_Y_LO)
            s := calldataload(add(input, 0x1e0))
            mstore(add(terms, 0x9e0), s)
            success := and(success, lt(s, R))
            // Element 16: PUB_16
            mstore(add(terms, 0xa00), PUB_16_X_HI)
            mstore(add(terms, 0xa20), PUB_16_X_LO)
            mstore(add(terms, 0xa40), PUB_16_Y_HI)
            mstore(add(terms, 0xa60), PUB_16_Y_LO)
            s := calldataload(add(input, 0x200))
            mstore(add(terms, 0xa80), s)
            success := and(success, lt(s, R))
            // Element 17: PUB_17
            mstore(add(terms, 0xaa0), PUB_17_X_HI)
            mstore(add(terms, 0xac0), PUB_17_X_LO)
            mstore(add(terms, 0xae0), PUB_17_Y_HI)
            mstore(add(terms, 0xb00), PUB_17_Y_LO)
            s := mload(publicCommitments)
            mstore(add(terms, 0xb20), s)
            success := and(success, lt(s, R))

            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1MSM, terms, 0xb40, terms, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))
            // verifyProof has already subgroup-checked this commitment in the Pedersen pairing.
            mcopy(add(f, 0x80), commitments, 0x80)
            success := and(success, staticcall(gas(), PRECOMPILE_BLS12_G1ADD, f, 0x100, f, 0x80))
            success := and(success, eq(returndatasize(), 0x80))

            x_hi := mload(f)
            x_lo := mload(add(f, 0x20))
            y_hi := mload(add(f, 0x40))
            y_lo := mload(add(f, 0x60))
        }
        if (!success) {
            // Either Public input not in field, or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert PublicInputNotInField();
        }
    }

    /// Verify an uncompressed Groth16 proof.
    /// @notice Reverts with InvalidProof if the proof is invalid or
    /// with PublicInputNotInField the public input is not reduced.
    /// @notice There is no return value. If the function does not revert, the
    /// proof was successfully verified.
    /// @param proof the serialized proof, containing Ar (96 bytes G1), Bs (192 bytes G2),
    /// Krs (96 bytes G1) = 384 bytes total.
    /// Followed by commitments (1 × 96 bytes G1) and commitmentPok (96 bytes G1).
    /// @param input the public input field elements in the scalar field Fr.
    /// Elements must be reduced.
    function verifyProof(
        bytes calldata proof,
        uint256[17] calldata input
    ) public view {
        require(proof.length == 576, "invalid proof length");
        // Load commitment points and compute public commitment hashes
        uint256[1] memory publicCommitments;
        uint256[4] memory commitments;

        // Load commitment points from proof (padded to 128 bytes each in memory).
        // Translate canonical gnark infinity (0x40 || 0^95) to EIP-2537 all-zeros
        // and reject unflagged all-zeros, while leaving raw calldata untouched for hashing.
        bool commitmentValid = true;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            // Commitment 0: decode canonical 96-byte G1 from calldata into 128-byte EIP-2537 slot
            commitmentValid := and(commitmentValid, decodeG1(add(commitments, 0x0), add(proof.offset, 0x180)))
        }
        if (!commitmentValid) {
            revert CommitmentInvalid();
        }

        // Compute public commitment hashes
        uint256[] memory publicAndCommitmentCommitted;

        // Hash: keccak256(commitment_raw_bytes || publicAndCommitmentCommitted) % R
        // The commitment raw bytes are 96 bytes from calldata
        {
            bytes memory hashInput = abi.encodePacked(
                proof[384:480],
                publicAndCommitmentCommitted
            );
            publicCommitments[0] = uint256(keccak256(hashInput)) % R;
        }

        // Verify Pedersen commitments
        bool success;
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }

            let f := mload(0x40)

            // Pair 0: e(commitment, GSigmaNeg)
            // Load commitment G1 point (already padded in commitments memory)
            mcopy(f, commitments, 0x80)
            // GSigmaNeg G2 point
            mstore(add(f, 0x80), PEDERSEN_GSIGMANEG_X_0_HI)
            mstore(add(f, 0xa0), PEDERSEN_GSIGMANEG_X_0_LO)
            mstore(add(f, 0xc0), PEDERSEN_GSIGMANEG_X_1_HI)
            mstore(add(f, 0xe0), PEDERSEN_GSIGMANEG_X_1_LO)
            mstore(add(f, 0x100), PEDERSEN_GSIGMANEG_Y_0_HI)
            mstore(add(f, 0x120), PEDERSEN_GSIGMANEG_Y_0_LO)
            mstore(add(f, 0x140), PEDERSEN_GSIGMANEG_Y_1_HI)
            mstore(add(f, 0x160), PEDERSEN_GSIGMANEG_Y_1_LO)

            // Pair 1: e(Pok, G)
            // Decode canonical 96-byte PoK from proof calldata (at offset after commitments)
            success := decodeG1(add(f, 0x180), add(proof.offset, 0x1e0))
            // G point
            mstore(add(f, 0x200), PEDERSEN_G_X_0_HI)
            mstore(add(f, 0x220), PEDERSEN_G_X_0_LO)
            mstore(add(f, 0x240), PEDERSEN_G_X_1_HI)
            mstore(add(f, 0x260), PEDERSEN_G_X_1_LO)
            mstore(add(f, 0x280), PEDERSEN_G_Y_0_HI)
            mstore(add(f, 0x2a0), PEDERSEN_G_Y_0_LO)
            mstore(add(f, 0x2c0), PEDERSEN_G_Y_1_HI)
            mstore(add(f, 0x2e0), PEDERSEN_G_Y_1_LO)

            // BLS12_PAIR: 2 pairs × 384 bytes = 768 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x300, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            revert CommitmentInvalid();
        }

        (uint256 Lx_hi, uint256 Lx_lo, uint256 Ly_hi, uint256 Ly_lo) = publicInputMSM(
            input,
            publicCommitments,
            commitments
        );

        // Verify the Groth16 pairing equation:
        // e(A, B) · e(C, -δ) · e(α, -β) · e(L_pub, -γ) = 1
        //
        // Pairing input: 4 pairs × (G1[128] + G2[256]) = 4 × 384 = 1536 bytes
        assembly ("memory-safe") {
            function decodeG1(dst, src) -> ok {
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let rest := or(w1, w2)
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                mstore(dst, shr(128, w0))
                mstore(add(dst, 0x20), or(shl(128, w0), shr(128, w1)))
                mstore(add(dst, 0x40), shr(128, shl(128, w1)))
                mstore(add(dst, 0x60), w2)
            }
            function decodeG2(dst, src) -> ok {
                // gnark-crypto serializes G2 as (X.A1, X.A0, Y.A1, Y.A0);
                // EIP-2537 expects (X.A0, X.A1, Y.A0, Y.A1). Check canonical
                // infinity (0x40 || 0^191) and reject unflagged all-zeros before reordering.
                let w0 := calldataload(src)
                let w1 := calldataload(add(src, 0x20))
                let w2 := calldataload(add(src, 0x40))
                let w3 := calldataload(add(src, 0x60))
                let w4 := calldataload(add(src, 0x80))
                let w5 := calldataload(add(src, 0xa0))
                let rest := or(or(w1, w2), or(w3, or(w4, w5)))
                ok := iszero(iszero(or(w0, rest)))
                if iszero(or(xor(w0, shl(248, 0x40)), rest)) {
                    w0 := 0
                }
                // X.A0
                mstore(dst, shr(128, shl(128, w1)))
                mstore(add(dst, 0x20), w2)
                // X.A1
                mstore(add(dst, 0x40), shr(128, w0))
                mstore(add(dst, 0x60), or(shl(128, w0), shr(128, w1)))
                // Y.A0
                mstore(add(dst, 0x80), shr(128, shl(128, w4)))
                mstore(add(dst, 0xa0), w5)
                // Y.A1
                mstore(add(dst, 0xc0), shr(128, w3))
                mstore(add(dst, 0xe0), or(shl(128, w3), shr(128, w4)))
            }

            let f := mload(0x40)

            // Pair 0: e(A, B)
            // A (G1): 96 bytes at proof offset 0x00
            success := decodeG1(f, proof.offset)
            // B (G2): 192 bytes at proof offset 0x60
            success := and(success, decodeG2(add(f, 0x80), add(proof.offset, 0x60)))

            // Pair 1: e(C, -δ)
            // C (G1): 96 bytes at proof offset 0x120
            success := and(success, decodeG1(add(f, 0x180), add(proof.offset, 0x120)))
            // -δ (constant G2)
            mstore(add(f, 0x200), DELTA_NEG_X_0_HI)
            mstore(add(f, 0x220), DELTA_NEG_X_0_LO)
            mstore(add(f, 0x240), DELTA_NEG_X_1_HI)
            mstore(add(f, 0x260), DELTA_NEG_X_1_LO)
            mstore(add(f, 0x280), DELTA_NEG_Y_0_HI)
            mstore(add(f, 0x2a0), DELTA_NEG_Y_0_LO)
            mstore(add(f, 0x2c0), DELTA_NEG_Y_1_HI)
            mstore(add(f, 0x2e0), DELTA_NEG_Y_1_LO)

            // Pair 2: e(α, -β)
            mstore(add(f, 0x300), ALPHA_X_HI)
            mstore(add(f, 0x320), ALPHA_X_LO)
            mstore(add(f, 0x340), ALPHA_Y_HI)
            mstore(add(f, 0x360), ALPHA_Y_LO)
            mstore(add(f, 0x380), BETA_NEG_X_0_HI)
            mstore(add(f, 0x3a0), BETA_NEG_X_0_LO)
            mstore(add(f, 0x3c0), BETA_NEG_X_1_HI)
            mstore(add(f, 0x3e0), BETA_NEG_X_1_LO)
            mstore(add(f, 0x400), BETA_NEG_Y_0_HI)
            mstore(add(f, 0x420), BETA_NEG_Y_0_LO)
            mstore(add(f, 0x440), BETA_NEG_Y_1_HI)
            mstore(add(f, 0x460), BETA_NEG_Y_1_LO)

            // Pair 3: e(L_pub, -γ)
            mstore(add(f, 0x480), Lx_hi)
            mstore(add(f, 0x4a0), Lx_lo)
            mstore(add(f, 0x4c0), Ly_hi)
            mstore(add(f, 0x4e0), Ly_lo)
            mstore(add(f, 0x500), GAMMA_NEG_X_0_HI)
            mstore(add(f, 0x520), GAMMA_NEG_X_0_LO)
            mstore(add(f, 0x540), GAMMA_NEG_X_1_HI)
            mstore(add(f, 0x560), GAMMA_NEG_X_1_LO)
            mstore(add(f, 0x580), GAMMA_NEG_Y_0_HI)
            mstore(add(f, 0x5a0), GAMMA_NEG_Y_0_LO)
            mstore(add(f, 0x5c0), GAMMA_NEG_Y_1_HI)
            mstore(add(f, 0x5e0), GAMMA_NEG_Y_1_LO)

            // BLS12_PAIR: 4 pairs × 384 bytes = 1536 bytes
            if success {
                success := staticcall(gas(), PRECOMPILE_BLS12_PAIR, f, 0x600, f, 0x20)
                success := and(success, and(eq(returndatasize(), 0x20), eq(mload(f), 1)))
            }
        }
        if (!success) {
            // Either proof or verification key invalid.
            // We assume the contract is correctly generated, so the verification key is valid.
            revert ProofInvalid();
        }
    }
}
