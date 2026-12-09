<?php

class Poly1305Test extends PHPUnit_Framework_TestCase
{
    /**
     * @before
     */
    public function before()
    {
        ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = true;
    }

    public function testBlockBoundariesInBothMultiplyModes()
    {
        // Tags computed independently modulo 2^130 - 5, with the standard r clamp.
        $cases = array(
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 0, '757c838a91989fa6adb4bbc2c9d0d7de'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 1, '898da2a7bbe0f6dbef344b1024899f54'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 15, '81982b01784bcf8f225812c740a9bbea'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 16, 'e7674a452e6206cf12a24ded5612fb76'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 17, '6bb06a431e427e00a345c426036f84a8'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 31, '8d593bd9685d3052b45fd32f6ace1520'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 32, '51a3c37c41ef9f2067c8d8d5ade37e9a'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 33, '8b930253dfd7f5bb8f27b4619ba7a83f'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 63, 'f653ca4995605c48ce1da17408fbc378'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 64, '6adb1938460fcaf91b7744d224d3fae3'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 65, '5ffc9511a82a96edbc44e0c7a0052007'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 257, '859554b9b8a35ec97b7b0ae7f3dc68c8'),
            array('050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7de', 1024, 'd4a48c9cd2bb5641d8a598aefbf936c2'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 0, 'ffffffffffffffffffffffffffffffff'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 1, '12ffff0f0cfcff0f0cfcff0f0cfcff0f'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 15, 'b5ea22b8e7c3a4e2ba3fc5ab2c5e8f1a'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 16, 'f02a77521c01f679ec7913405b95daaf'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 17, 'f9a28c166c77f8d000c0c8f5059f4dd5'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 31, 'dd73b0752756ab4813bb2ba3aceb814c'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 32, '19b545ed90c780f8b5654a9491d8f20b'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 33, '00561fadcc35ae1a64c308b9fa53a150'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 63, 'b9e850d27eab34e2dfe5a7504fc1a5b9'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 64, 'cccecfc19009e0b657c84b46660e47b9'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 65, '5fce834e035f468cc1f57a49a3f4a322'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 257, '58837028351e9a9962bef5cf08c7c1bb'),
            array('ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', 1024, 'b362d3aa992bc25a776b312a8c1fafc3'),
        );
        $fastMult = ParagonIE_Sodium_Compat::$fastMult;
        try {
            foreach ($cases as $case) {
                $key = ParagonIE_Sodium_Core_Util::hex2bin($case[0]);
                $length = $case[1];
                $message = '';
                for ($i = 0; $i < $length; ++$i) {
                    $message .= chr(($i * 29 + $length) & 255);
                }
                foreach (array(false, true) as $mode) {
                    ParagonIE_Sodium_Compat::$fastMult = $mode;
                    $state = PHP_INT_SIZE === 4
                        ? new ParagonIE_Sodium_Core32_Poly1305_State($key)
                        : new ParagonIE_Sodium_Core_Poly1305_State($key);
                    $state->update($message);
                    $this->assertSame($case[2], bin2hex($state->finish()));
                    $state = PHP_INT_SIZE === 4
                        ? new ParagonIE_Sodium_Core32_Poly1305_State($key)
                        : new ParagonIE_Sodium_Core_Poly1305_State($key);
                    for ($offset = 0; $offset < $length; $offset += 13) {
                        $state->update(substr($message, $offset, 13));
                    }
                    $this->assertSame($case[2], bin2hex($state->finish()));
                }
            }
        } catch (Exception $ex) {
            ParagonIE_Sodium_Compat::$fastMult = $fastMult;
            throw $ex;
        }
        ParagonIE_Sodium_Compat::$fastMult = $fastMult;
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth()
     * @ref https://tools.ietf.org/html/draft-agl-tls-chacha20poly1305-04#page-12
     */
    public function testVectorA()
    {
        $msg = ParagonIE_Sodium_Core_Util::hex2bin('0000000000000000000000000000000000000000000000000000000000000000');
        $key = ParagonIE_Sodium_Core_Util::hex2bin('746869732069732033322d62797465206b657920666f7220506f6c7931333035');
        $this->assertSame(
            '49ec78090e481ec6c26b33b91ccc0307',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'crypto_onetimeauth is broken'
        );
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth()
     * @ref https://tools.ietf.org/html/draft-agl-tls-chacha20poly1305-04#page-12
     */
    public function testVectorB()
    {
        $msg = ParagonIE_Sodium_Core_Util::hex2bin('48656c6c6f20776f726c6421');
        $key = ParagonIE_Sodium_Core_Util::hex2bin('746869732069732033322d62797465206b657920666f7220506f6c7931333035');
        $this->assertSame(
            'a6f745008f81c916a20dcc74eef2b2f0',
            ParagonIE_Sodium_Core_Util::bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'crypto_onetimeauth is broken'
        );
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth()
     *
     * A large message test vector.
     *
     * @ref https://github.com/jedisct1/libsodium/blob/master/test/default/onetimeauth2.c
     */
    public function testVectorC()
    {
        $msg = ParagonIE_Sodium_Core_Util::intArrayToString(
            array(
                0x8e, 0x99, 0x3b, 0x9f, 0x48, 0x68, 0x12, 0x73, 0xc2, 0x96, 0x50, 0xba,
                0x32, 0xfc, 0x76, 0xce, 0x48, 0x33, 0x2e, 0xa7, 0x16, 0x4d, 0x96, 0xa4,
                0x47, 0x6f, 0xb8, 0xc5, 0x31, 0xa1, 0x18, 0x6a, 0xc0, 0xdf, 0xc1, 0x7c,
                0x98, 0xdc, 0xe8, 0x7b, 0x4d, 0xa7, 0xf0, 0x11, 0xec, 0x48, 0xc9, 0x72,
                0x71, 0xd2, 0xc2, 0x0f, 0x9b, 0x92, 0x8f, 0xe2, 0x27, 0x0d, 0x6f, 0xb8,
                0x63, 0xd5, 0x17, 0x38, 0xb4, 0x8e, 0xee, 0xe3, 0x14, 0xa7, 0xcc, 0x8a,
                0xb9, 0x32, 0x16, 0x45, 0x48, 0xe5, 0x26, 0xae, 0x90, 0x22, 0x43, 0x68,
                0x51, 0x7a, 0xcf, 0xea, 0xbd, 0x6b, 0xb3, 0x73, 0x2b, 0xc0, 0xe9, 0xda,
                0x99, 0x83, 0x2b, 0x61, 0xca, 0x01, 0xb6, 0xde, 0x56, 0x24, 0x4a, 0x9e,
                0x88, 0xd5, 0xf9, 0xb3, 0x79, 0x73, 0xf6, 0x22, 0xa4, 0x3d, 0x14, 0xa6,
                0x59, 0x9b, 0x1f, 0x65, 0x4c, 0xb4, 0x5a, 0x74, 0xe3, 0x55, 0xa5
            )
        );
        ;
        $key = ParagonIE_Sodium_Core_Util::intArrayToString(
            array(
                0xee, 0xa6, 0xa7, 0x25, 0x1c, 0x1e, 0x72, 0x91, 0x6d, 0x11, 0xc2,
                0xcb, 0x21, 0x4d, 0x3c, 0x25, 0x25, 0x39, 0x12, 0x1d, 0x8e, 0x23,
                0x4e, 0x65, 0x2d, 0x65, 0x1f, 0xa4, 0xc8, 0xcf, 0xf8, 0x80
            )
        );
        $tag = ParagonIE_Sodium_Core_Util::intArrayToString(
            array(
                0xf3, 0xff, 0xc7, 0x70, 0x3f, 0x94, 0x00, 0xe5,
                0x2a, 0x7d, 0xfb, 0x4b, 0x3d, 0x33, 0x05, 0xd9
            )
        );

        $this->assertSame(
            bin2hex($tag),
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'crypto_onetimeauth is broken -- IETF test vector'
        );
        $this->assertTrue(
            PHP_INT_SIZE === 4
                ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth_verify($tag, $msg, $key)
                : ParagonIE_Sodium_Core_Poly1305::onetimeauth_verify($tag, $msg, $key),
            'crypto_onetimeauth_verify is broken -- IETF test vector'
        );
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth()
     */
    public function testOdd()
    {
        $msg = str_repeat('a', 29);
        $key = ParagonIE_Sodium_Core_Util::hex2bin('69d5eae6e17623da87404bc791a408dfb1be300f43e10b96876134d5537dfcff');
        $this->assertSame(
            '1e57d95d70615c7a83a02e1156ef217c',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'Weird message length'
        );
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth()
     */
    public function testEmpty()
    {

        $msg = ParagonIE_Sodium_Core_Util::hex2bin('00');
        $key = ParagonIE_Sodium_Core_Util::hex2bin('746869732069732033322d62797465206b657920666f7220506f6c7931333035');
        $this->assertSame(
            '6bd9e189698fdb93509f9ea633aba49a',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'null byte message'
        );

        $msg = '';
        $key = ParagonIE_Sodium_Core_Util::hex2bin('746869732069732033322d62797465206b657920666f7220506f6c7931333035');
        $this->assertSame(
            '6b657920666f7220506f6c7931333035',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'Empty message'
        );

        $msg = ParagonIE_Sodium_Core_Util::hex2bin('00');
        $this->assertSame(
            '6bd9e189698fdb93509f9ea633aba49a',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'null byte message'
        );

        $msg = ParagonIE_Sodium_Core_Util::hex2bin('0000');
        $this->assertSame(
            'e865ed88cf729289c36f9cab5e35a8a9',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            'double null byte message'
        );
        $msg = ParagonIE_Sodium_Core_Util::hex2bin('00000000000000000000000000000000');
        $this->assertSame(
            'fc27bd24ceb202210cee247cc704af35',
            bin2hex(
                PHP_INT_SIZE === 4
                    ? ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key)
                    : ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key)
            ),
            '16 null byte message'
        );
    }

    /**
     * @covers ParagonIE_Sodium_Core_Poly1305::onetimeauth_verify()
     */
    public function testRandomVerify()
    {
        $msg = random_bytes(random_int(1, 1000));
        $key = random_bytes(32);

        if (PHP_INT_SIZE === 4) {
            $mac = ParagonIE_Sodium_Core32_Poly1305::onetimeauth($msg, $key);
            $this->assertTrue(
                ParagonIE_Sodium_Core32_Poly1305::onetimeauth_verify($mac, $msg, $key),
                'crypto_onetimeauth_verify is broken'
            );
        } else {
            $mac = ParagonIE_Sodium_Core_Poly1305::onetimeauth($msg, $key);
            $this->assertTrue(
                ParagonIE_Sodium_Core_Poly1305::onetimeauth_verify($mac, $msg, $key),
                'crypto_onetimeauth_verify is broken'
            );
        }
    }
}
