<?php

if (class_exists('ParagonIE_Sodium_Core_HSalsa20', false)) {
    return;
}

/**
 * Class ParagonIE_Sodium_Core_HSalsa20
 */
abstract class ParagonIE_Sodium_Core_HSalsa20 extends ParagonIE_Sodium_Core_Salsa20
{
    /**
     * Calculate an hsalsa20 hash of a single block
     *
     * HSalsa20 doesn't have a counter and will never be used for more than
     * one block (used to derive a subkey for xsalsa20).
     *
     * @internal You should not use this directly from another application
     *
     * @param string $in
     * @param string $k
     * @param string|null $c
     * @return string
     * @throws TypeError
     */
    public static function hsalsa20($in, $k, $c = null)
    {
        if ($c === null) {
            $x0  = 0x61707865;
            $x5  = 0x3320646e;
            $x10 = 0x79622d32;
            $x15 = 0x6b206574;
        } else {
            $x0  = self::load_4(self::substr($c, 0, 4));
            $x5  = self::load_4(self::substr($c, 4, 4));
            $x10 = self::load_4(self::substr($c, 8, 4));
            $x15 = self::load_4(self::substr($c, 12, 4));
        }
        $x1  = self::load_4(self::substr($k, 0, 4));
        $x2  = self::load_4(self::substr($k, 4, 4));
        $x3  = self::load_4(self::substr($k, 8, 4));
        $x4  = self::load_4(self::substr($k, 12, 4));
        $x11 = self::load_4(self::substr($k, 16, 4));
        $x12 = self::load_4(self::substr($k, 20, 4));
        $x13 = self::load_4(self::substr($k, 24, 4));
        $x14 = self::load_4(self::substr($k, 28, 4));
        $x6  = self::load_4(self::substr($in, 0, 4));
        $x7  = self::load_4(self::substr($in, 4, 4));
        $x8  = self::load_4(self::substr($in, 8, 4));
        $x9  = self::load_4(self::substr($in, 12, 4));

        for ($i = self::ROUNDS; $i > 0; $i -= 2) {
            $sum = ($x0 + $x12) & 0xffffffff;
            $x4 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x4 + $x0) & 0xffffffff;
            $x8 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x8 + $x4) & 0xffffffff;
            $x12 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x12 + $x8) & 0xffffffff;
            $x0 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x5 + $x1) & 0xffffffff;
            $x9 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x9 + $x5) & 0xffffffff;
            $x13 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x13 + $x9) & 0xffffffff;
            $x1 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x1 + $x13) & 0xffffffff;
            $x5 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x10 + $x6) & 0xffffffff;
            $x14 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x14 + $x10) & 0xffffffff;
            $x2 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x2 + $x14) & 0xffffffff;
            $x6 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x6 + $x2) & 0xffffffff;
            $x10 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x15 + $x11) & 0xffffffff;
            $x3 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x3 + $x15) & 0xffffffff;
            $x7 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x7 + $x3) & 0xffffffff;
            $x11 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x11 + $x7) & 0xffffffff;
            $x15 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x0 + $x3) & 0xffffffff;
            $x1 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x1 + $x0) & 0xffffffff;
            $x2 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x2 + $x1) & 0xffffffff;
            $x3 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x3 + $x2) & 0xffffffff;
            $x0 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x5 + $x4) & 0xffffffff;
            $x6 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x6 + $x5) & 0xffffffff;
            $x7 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x7 + $x6) & 0xffffffff;
            $x4 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x4 + $x7) & 0xffffffff;
            $x5 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x10 + $x9) & 0xffffffff;
            $x11 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x11 + $x10) & 0xffffffff;
            $x8 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x8 + $x11) & 0xffffffff;
            $x9 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x9 + $x8) & 0xffffffff;
            $x10 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
            $sum = ($x15 + $x14) & 0xffffffff;
            $x12 ^= (($sum << 7) & 0xffffffff) | ($sum >> 25);
            $sum = ($x12 + $x15) & 0xffffffff;
            $x13 ^= (($sum << 9) & 0xffffffff) | ($sum >> 23);
            $sum = ($x13 + $x12) & 0xffffffff;
            $x14 ^= (($sum << 13) & 0xffffffff) | ($sum >> 19);
            $sum = ($x14 + $x13) & 0xffffffff;
            $x15 ^= (($sum << 18) & 0xffffffff) | ($sum >> 14);
        }

        return self::store32_le($x0) .
            self::store32_le($x5) .
            self::store32_le($x10) .
            self::store32_le($x15) .
            self::store32_le($x6) .
            self::store32_le($x7) .
            self::store32_le($x8) .
            self::store32_le($x9);
    }
}
