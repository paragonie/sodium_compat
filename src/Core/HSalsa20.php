<?php
declare(strict_types=1);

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
    public static function hsalsa20(
        string $in,
        #[SensitiveParameter]
        string $k,
        ?string $c = null
    ): string {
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
        if (self::strlen($k) < 32) {
            throw new RangeException('Key must be 32 bytes long');
        }
        if (self::strlen($in) < 16) {
            throw new RangeException('Input must be at least 16 bytes long');
        }
        /** @var array<int, int> $words */
        $words = unpack('V8', $k);
        [, $x1, $x2, $x3, $x4, $x11, $x12, $x13, $x14] = $words;
        unset($words);
        /** @var array<int, int> $words */
        $words = unpack('V4', $in);
        [, $x6, $x7, $x8, $x9] = $words;
        unset($words);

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

        return pack('V8', $x0, $x5, $x10, $x15, $x6, $x7, $x8, $x9);
    }
}
