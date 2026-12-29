// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @title Poseidon2Compress
/// @notice Width-2 Poseidon2 compression over the BLS12-381 scalar field.
/// @dev Parameters match gnark-crypto v0.23.0 default:
///      Poseidon2-BLS12_381[t=2,rF=6,rP=50,d=5].
///      Compress(left, right) = permute(left, right)[1] + right.
library Poseidon2Compress {
    uint256 internal constant MODULUS = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;



    function _rk0() private pure returns (uint256[56] memory k) {
        k[0] = 0x30ad66715875b7f8f573a3fccb0239fe6f3835ecd52d8475ea97cf0515d8067b;
        k[1] = 0x26da63e9fd39692199b152e604858e6086ac3dbe2099951fb2bbb80a6399d024;
        k[2] = 0x3460284102aa67ecf48ac45309aceeeccb057c512fc68257294987b6e21f6b99;
        k[3] = 0x53f2b48552da5bfb9f29407e07620c27ee8048729a867db40af6df6a44333b34;
        k[4] = 0x27704e1a76333693596cdc706b642d73066aec48cccb13da6f76edee960bd205;
        k[5] = 0x19b27d25952730231378b8390ae5a6eb70122b6f8e9c0b9461c241c80457e959;
        k[6] = 0x46f8789105e704b75d73fb568bbb6869dcf4945fe0478d2889555968e3842323;
        k[7] = 0x16e684b282e982ae970e43db1276c4bd63be88cda96b29d1ae29347ade65f6a5;
        k[8] = 0x0c24f2fa02fe7ace1f5761ffacbfd26daf7d962a7ca5b01742b9519d2b07ec63;
        k[9] = 0x6166b462619b79e26f0ca9da544d3a58ae4e69b590482b52e2920b7995383e53;
        k[10] = 0x2b8eb86a73b9dfa65b56cd38345db38130b74df9f2312aacf52bee6a5d9a61a8;
        k[11] = 0x72e69e109aea15ef4c251d59790d527b4411d79b9fba48385b90f978a0810721;
        k[12] = 0x20c4222f8e997a4d334a93c19f0d61b74d9ea5116472974f7a6b050861952458;
        k[13] = 0x16f7969c01ad7ecd176845838acc716c294c2fb5062f8fbf41d372d10c5c4fcc;
        k[14] = 0x6e96fd5e18290eb98182bfed169d8e289a81387f735a9237b5e6521613a01f6e;
        k[15] = 0x1fdbbbe12312edc895bb61519f8d28eca7a6e0bd19d2ba7b53bee02f92e340cd;
        k[16] = 0x1def9d3c9d3445256697646d7bba088d9e32d18aaec9f3c4ea35bc594d3484d5;
        k[17] = 0x68ffdf30f948da034925398b4304a00675403102916076b3941a560994b7f475;
        k[18] = 0x28faaa69eac9f4be0d19af1bc9f07cf7b0db697fbe79933785905e576e589830;
        k[19] = 0x266769123a962f8743c328ae208c7422d2580108d20234ffc7a2a39f19f24bb0;
        k[20] = 0x18f7cea8a1cb110e28be90779966cc2047321f4e0e2b2234ec4e01e44a30f197;
        k[21] = 0x4d13ffa902e5b02a23974e0129a2cf9c675c1eafc4ecfe5462c2c5f2d93aa012;
        k[22] = 0x5f6dbddf53766bd0b171ae058514437e068b4c01d251f1a90113663ac2e2397e;
        k[23] = 0x220c7a998104a1d62c7da2350efa8dfc8803fbe42be8a91056e088518bb27e93;
        k[24] = 0x1bcfeb3170ca2c8f34b0d08da77607df297b1a9f1e85bdb33542328a1e0d1af2;
        k[25] = 0x0bf4759c30b67df1f7d842481cd432855222e3c57d056c50ee4d3300ed1dfac3;
        k[26] = 0x6347b26be65ba6fa175ea02b99b26c94dd208bb4e40ea10edd57e4aadf8b8bbf;
        k[27] = 0x4a4ce49fcfc9ca9933f2688d3b8663e5fa00421676e441e9796cefc8b08ef6f4;
        k[28] = 0x31f1b7c6160908610385626d16e6334ac28d9f33a68ed96f8abbed6ac5f5f01d;
        k[29] = 0x5ef6b4843259965bd68234e198bd12369d15653b3690429038ff802dcbb878ae;
        k[30] = 0x051f7af507ebdacee937f9fdc2b06be349a534cf2caafc4fa759cda1a47b6efa;
        k[31] = 0x4e14eddbfb582b0cfee8712543db4cff872f07298c8db6b5ccec0303a1b315d2;
        k[32] = 0x0d85b675e0c4bf8fd5837f4bf620879b3a87083fa66b7979f583186efd63ea26;
        k[33] = 0x3903d84d866ef61d6bfa81c5d8fcdab07af31f0ef0eb01df1f608331ddff446c;
        k[34] = 0x0a2c6782aa38f553c6c84550fa70884f6bb66a6e8f3999ed8cafbad1354d5a5b;
        k[35] = 0x6fb7cb0b5d690d5319b9733263dda9ed8ce1656a0a1265ae8118fb75f506d43f;
        k[36] = 0x6867f41eb71a34dea00ce871f5f631bcadbf4ed61fd741c666bc2cb99e3d11bd;
        k[37] = 0x49f2316cd73e6a1aa601f1421f7b08452ec61beb6a3df02fe8d53966ddea97f4;
        k[38] = 0x5457329c2be450225059922e37a6c04c3caf6f6b4765c4c27de9cd8eae833e5b;
        k[39] = 0x117fb863e88f008a50f758f06345e45901e323262bdf9f8aaf0ab790c99a1332;
        k[40] = 0x458d6ccb0c716dd329421608ec011251ab94c811ad6e899bac75933865d7eabf;
        k[41] = 0x1dcea749bcfee2fbeda12c37c790e707b58e10de2f23000a01d60543895840a6;
        k[42] = 0x172352d22248dcbc908cac24ed901072ed19cfad992235c1abaa9fc54e011bb8;
        k[43] = 0x46dec23da655a456bac8785c75ee251c86153dd3de0ab8f458bb8d390147c8a5;
        k[44] = 0x71aa7ac592aaddd755aec1c692af66549de386366434feedf75fadf0687d09da;
        k[45] = 0x53e54d01d3f3df674ed77e51cb2809f5ecb27e3bf429c646b069266bacad6419;
        k[46] = 0x42854f2d7dc19a539d8cdc0ed589cacacf1e4f1e6b666c5ab4a33fd2c1465fbe;
        k[47] = 0x5e4b94cb8d183e084194ffdcdd64c85565dd931baca4ae4e381af83e4f85f4d3;
        k[48] = 0x5f0f99209e028924c579fc2ab3337065b7e11b15179b775ee29438075ff7b7af;
        k[49] = 0x456f93d438b421dd85642a2236b9f23635e5f9067918b6f217e8bd62c6196158;
        k[50] = 0x12bb7020ddf0651239e2135468054a3bc6d9f2036c6b5a51983b2283a6a7320c;
        k[51] = 0x40984dc1779c6aa86643f63d32c4e6ef86fab8b55dfed98de14f1f3395ebc75c;
        k[52] = 0x02a1c6ef1e05dd1111c382e4bfeb6e44fa887b2c4be934df0fa3fe7248de0cfb;
        k[53] = 0x47d4c4842b518b5af97b8f856ae557e9105f7c4e7036e43b35bf76abc7dbd54f;
        k[54] = 0x28f4d5d4d89a5b0d6da546a734bb1aca2f2409694940ce52e4cac81e91a534b6;
        k[55] = 0x3d97c5422e9684be7f6f6273dfcb085b5dc723fa18bac3d113fef9a218b914b6;
    }

    function _rk1() private pure returns (uint256[56] memory k) {
        k[0] = 0x5c3023f1195e979990cefb861e7c6dd5695b824302b4a36341231648572a331c;
        k[1] = 0x0349c6d329bcd5d3daf38c4d4baadda1ccaa7afc91d2610edef470c131344599;
        k[2] = 0x4108225ffbd2d84fd7021b5ab6718b58fc276b71083d9b54a864a10000afd639;
        k[3] = 0;
        k[4] = 0;
        k[5] = 0;
        k[6] = 0;
        k[7] = 0;
        k[8] = 0;
        k[9] = 0;
        k[10] = 0;
        k[11] = 0;
        k[12] = 0;
        k[13] = 0;
        k[14] = 0;
        k[15] = 0;
        k[16] = 0;
        k[17] = 0;
        k[18] = 0;
        k[19] = 0;
        k[20] = 0;
        k[21] = 0;
        k[22] = 0;
        k[23] = 0;
        k[24] = 0;
        k[25] = 0;
        k[26] = 0;
        k[27] = 0;
        k[28] = 0;
        k[29] = 0;
        k[30] = 0;
        k[31] = 0;
        k[32] = 0;
        k[33] = 0;
        k[34] = 0;
        k[35] = 0;
        k[36] = 0;
        k[37] = 0;
        k[38] = 0;
        k[39] = 0;
        k[40] = 0;
        k[41] = 0;
        k[42] = 0;
        k[43] = 0;
        k[44] = 0;
        k[45] = 0;
        k[46] = 0;
        k[47] = 0;
        k[48] = 0;
        k[49] = 0;
        k[50] = 0;
        k[51] = 0;
        k[52] = 0;
        k[53] = 0x10392a6a40f9e59b521152d150372545f380c163885b13d910c4238a6eb0321b;
        k[54] = 0x053f8faaa5978246a87081143d59fef9cb70032540fd19f729b83425f313e8cb;
        k[55] = 0x6dc0d4ce6b24d2dc26e73435cf85aa6e9c093a5776d1a50dfe99aa162c6572b4;
    }

    function compress(uint256 left, uint256 right) internal pure returns (uint256) {
        require(left < MODULUS && right < MODULUS, "poseidon2: input");
        (, uint256 s1) = _permute(left, right);
        return addmod(s1, right, MODULUS);
    }

    function split(bytes32 word) internal pure returns (uint256 hi, uint256 lo) {
        hi = uint256(word) >> 128;
        lo = uint256(word) & ((1 << 128) - 1);
    }

    uint256 internal constant LEAF_TAG = 3;

    function leaf(bytes32 key, bytes32 nextKey, bytes32 value) internal pure returns (uint256) {
        (uint256 kh, uint256 kl) = split(key);
        (uint256 nh, uint256 nl) = split(nextKey);
        (uint256 vh, uint256 vl) = split(value);
        return compress(
            compress(LEAF_TAG, compress(kh, kl)),
            compress(compress(nh, nl), compress(vh, vl))
        );
    }

    function _permute(uint256 s0, uint256 s1) private pure returns (uint256, uint256) {
        // Round layout matches gnark: 3 full, 50 partial, 3 full.
        // Round keys are loaded once per compression.
        uint256[56] memory key0 = _rk0();
        uint256[56] memory key1 = _rk1();
        (s0, s1) = _external(s0, s1);
        for (uint256 r = 0; r < 3; r++) {
            s0 = addmod(s0, key0[r], MODULUS);
            s1 = addmod(s1, key1[r], MODULUS);
            s0 = _sbox(s0);
            s1 = _sbox(s1);
            (s0, s1) = _external(s0, s1);
        }
        for (uint256 r = 3; r < 53; r++) {
            s0 = addmod(s0, key0[r], MODULUS);
            s0 = _sbox(s0);
            (s0, s1) = _internal(s0, s1);
        }
        for (uint256 r = 53; r < 56; r++) {
            s0 = addmod(s0, key0[r], MODULUS);
            s1 = addmod(s1, key1[r], MODULUS);
            s0 = _sbox(s0);
            s1 = _sbox(s1);
            (s0, s1) = _external(s0, s1);
        }
        return (s0, s1);
    }

    function _sbox(uint256 x) private pure returns (uint256) {
        uint256 x2 = mulmod(x, x, MODULUS);
        uint256 x4 = mulmod(x2, x2, MODULUS);
        return mulmod(x4, x, MODULUS);
    }

    function _external(uint256 a, uint256 b) private pure returns (uint256, uint256) {
        // [2a+b, a+2b]
        uint256 t = addmod(a, b, MODULUS);
        return (addmod(t, a, MODULUS), addmod(t, b, MODULUS));
    }

    function _internal(uint256 a, uint256 b) private pure returns (uint256, uint256) {
        // [2a+b, a+3b]
        uint256 t = addmod(a, b, MODULUS);
        return (addmod(t, a, MODULUS), addmod(addmod(b, b, MODULUS), t, MODULUS));
    }
}
