<?php

use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\Before;
use PHPUnit\Framework\Attributes\CoversClass;

#[CoversClass(ParagonIE_Sodium_Core_SipHash::class)]
class SipHashTest extends TestCase
{
    /**
     * @before
     */
    #[Before]
    public function before(): void
    {
        ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = true;
    }

    public function testAdd(): void
    {
        $vectors = [
            [
                0x0123456789abcdef,
                0x456789abcdef0123,
                0x468acf13579acf12
            ],
            [
                0x0000000100000000,
                0x0000000000000100,
                0x0000000100000100
            ],
            [
                0x0000000100000000,
                0x0000000000000100,
                0x0000000100000100
            ],
            [
                0x0fffffffffffffff,
                0x0000000000000001,
                0x1000000000000000
            ]
        ];
        foreach ($vectors as $v) {
            list($a, $b, $c) = $v;
            # $this->assertSame($c, PHP_INT_MAX & ($a + $b));

            $sA = [
                $a >> 32,
                $a & 0xffffffff
            ];
            $sB = [
                $b >> 32,
                $b & 0xffffffff
            ];
            $sC = [
                ($c >> 32) & 0xffffffff,
                $c & 0xffffffff
            ];
            $this->assertSame(
                $sC,
                ParagonIE_Sodium_Core_SipHash::add($sA, $sB)
            );
        }
    }

    public function testRotl64(): void
    {
        $this->assertSame(
            [0x00010000, 0x00000000],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 16),
            'rotl_64 by 16'
        );
        $this->assertSame(
            [0x80000000, 0x00000000],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 31),
            'rotl_64 by 31'
        );
        $this->assertSame(
            [0x80000000, 0x00000000],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 95),
            'rotl_64 by 95 (reduce to 31)'
        );
        $this->assertSame(
            [0x00000000, 0x00000001],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 32),
            'rotl_64 by 32'
        );
        $this->assertSame(
            [0x00000000, 0x00000008],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 35),
            'rotl_64 by 35'
        );
        $this->assertSame(
            [0x00000000, 0x80000000],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 63),
            'rotl_64 by 63'
        );
        $this->assertSame(
            [0x00000001, 0x00000000],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0x00000001, 0x00000000, 64),
            'rotl_64 by 64'
        );
        $this->assertSame(
            [0x7DDF575A, 0x3BD5BD5B],
            ParagonIE_Sodium_Core_SipHash::rotl_64(0xDEADBEEF, 0xABAD1DEA, 17),
            'rotl_64 by 64'
        );
    }

    public function testSipRound(): void
    {
        $v = [
            0x736f6d65, // 0
            0x70736575, // 1
            0x646f7261, // 2
            0x6e646f6d, // 3
            0x6c796765, // 4
            0x6e657261, // 5
            0x74656462, // 6
            0x79746573  // 7
        ];
        $v = ParagonIE_Sodium_Core_SipHash::sipRound($v);
        $result = [
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_Util::store32_le($v[1]) .
                ParagonIE_Sodium_Core_Util::store32_le($v[0])
            ),
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_Util::store32_le($v[3]) .
                ParagonIE_Sodium_Core_Util::store32_le($v[2])
            ),
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_Util::store32_le($v[5]) .
                ParagonIE_Sodium_Core_Util::store32_le($v[4])
            ),
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_Util::store32_le($v[7]) .
                ParagonIE_Sodium_Core_Util::store32_le($v[6])
            )
        ];

        $this->assertEquals(
            [
                '7783895a96879463',
                '6623cacba61b65fe',
                'd2bd711a4350143b',
                'e114b92cc2d2e435'
            ],
            $result
        );
    }

    public function testEvenBlock(): void
    {
        $message = str_repeat("\xff", 32);
        $key = "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10";

        $this->assertSame(
            '7f965c8b580df016',
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_SipHash::sipHash24($message, $key)
            )
        );
    }

    public function testCryptoShorthash(): void
    {
        $message = 'this is just a test message';
        $key = str_repeat("\x80", 16);

        $this->assertSame(
            '3f188259b01151a7',
            ParagonIE_Sodium_Core_Util::bin2hex(
                ParagonIE_Sodium_Core_SipHash::sipHash24($message, $key)
            )
        );
    }

    public function testBlockAndLengthBoundaries(): void
    {
        $key = str_repeat("\x80", 16);
        // Reference outputs from sodium_crypto_shorthash().
        foreach ([
            7 => '0775ab33e7dd0e7d',
            8 => '3882134c64eee99b',
            9 => '268c1a3a140130d2',
            255 => 'bbf1b776c272d654',
            256 => '422232a95591fa2a',
            257 => '7f736646b06e18a9',
        ] as $length => $expected) {
            $message = str_repeat("\xff", $length);
            $this->assertSame($expected, bin2hex(ParagonIE_Sodium_Compat::crypto_shorthash($message, $key)));
        }
    }
}
