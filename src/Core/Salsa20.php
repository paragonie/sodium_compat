<?php
declare(strict_types=1);

if (class_exists('ParagonIE_Sodium_Core_Salsa20', false)) {
    return;
}

/**
 * Class ParagonIE_Sodium_Core_Salsa20
 */
abstract class ParagonIE_Sodium_Core_Salsa20 extends ParagonIE_Sodium_Core_Util
{
    const ROUNDS = 20;

    /**
     * Calculate an salsa20 hash of a single block
     *
     * @internal You should not use this directly from another application
     *
     * @param string $in
     * @param string $k
     * @param string|null $c
     * @return string
     * @throws TypeError
     */
    public static function core_salsa20(
        string $in,
        #[SensitiveParameter]
        string $k,
        ?string $c = null
    ): string {
        if (self::strlen($k) < 32) {
            throw new RangeException('Key must be 32 bytes long');
        }
        if ($c === null) {
            $j0  = $x0  = 0x61707865;
            $j5  = $x5  = 0x3320646e;
            $j10 = $x10 = 0x79622d32;
            $j15 = $x15 = 0x6b206574;
        } else {
            $j0  = $x0  = self::load_4(self::substr($c, 0, 4));
            $j5  = $x5  = self::load_4(self::substr($c, 4, 4));
            $j10 = $x10 = self::load_4(self::substr($c, 8, 4));
            $j15 = $x15 = self::load_4(self::substr($c, 12, 4));
        }
        $j1  = $x1  = self::load_4(self::substr($k, 0, 4));
        $j2  = $x2  = self::load_4(self::substr($k, 4, 4));
        $j3  = $x3  = self::load_4(self::substr($k, 8, 4));
        $j4  = $x4  = self::load_4(self::substr($k, 12, 4));
        $j6  = $x6  = self::load_4(self::substr($in, 0, 4));
        $j7  = $x7  = self::load_4(self::substr($in, 4, 4));
        $j8  = $x8  = self::load_4(self::substr($in, 8, 4));
        $j9  = $x9  = self::load_4(self::substr($in, 12, 4));
        $j11 = $x11 = self::load_4(self::substr($k, 16, 4));
        $j12 = $x12 = self::load_4(self::substr($k, 20, 4));
        $j13 = $x13 = self::load_4(self::substr($k, 24, 4));
        $j14 = $x14 = self::load_4(self::substr($k, 28, 4));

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

        $x0  += $j0;
        $x1  += $j1;
        $x2  += $j2;
        $x3  += $j3;
        $x4  += $j4;
        $x5  += $j5;
        $x6  += $j6;
        $x7  += $j7;
        $x8  += $j8;
        $x9  += $j9;
        $x10 += $j10;
        $x11 += $j11;
        $x12 += $j12;
        $x13 += $j13;
        $x14 += $j14;
        $x15 += $j15;

        return pack(
            'V16',
            $x0, $x1, $x2, $x3, $x4, $x5, $x6, $x7,
            $x8, $x9, $x10, $x11, $x12, $x13, $x14, $x15
        );
    }

    /**
     * @internal You should not use this directly from another application
     *
     * @param int $len
     * @param string $nonce
     * @param string $key
     * @return string
     * @throws SodiumException
     * @throws TypeError
     */
    public static function salsa20(
        int $len,
        string $nonce,
        #[SensitiveParameter]
        string $key
    ): string {
        if (self::strlen($key) !== 32) {
            throw new RangeException('Key must be 32 bytes long');
        }
        $kcopy = $key;
        $prefix = self::substr($nonce, 0, 8);
        $counter = 0;
        $c = '';
        while ($len >= 64) {
            $c .= self::core_salsa20($prefix . pack('P', $counter++), $kcopy);
            $len -= 64;
        }
        if ($len > 0) {
            $c .= self::substr(
                self::core_salsa20($prefix . pack('P', $counter), $kcopy),
                0,
                $len
            );
        }
        try {
            ParagonIE_Sodium_Compat::memzero($kcopy);
        } catch (SodiumException) {
            $kcopy = null;
        }
        return $c;
    }

    /**
     * @internal You should not use this directly from another application
     *
     * @param string $m
     * @param string $n
     * @param int $ic
     * @param string $k
     * @return string
     * @throws SodiumException
     * @throws TypeError
     */
    public static function salsa20_xor_ic(
        #[SensitiveParameter]
        string $m,
        string $n,
        int $ic,
        #[SensitiveParameter]
        string $k
    ): string {
        $mlen = self::strlen($m);
        if ($mlen < 1) {
            return '';
        }
        $kcopy = self::substr($k, 0, 32);
        $nonce = self::substr($n, 0, 8);
        $low = $ic & 0xffffffff;
        $high = ($ic >> 32) & 0xffffffff;

        $c = '';
        $offset = 0;
        do {
            $block = self::core_salsa20($nonce . pack('V2', $low, $high), $kcopy);
            // String XOR stops at the end of the final partial block.
            $c .= $block ^ self::substr($m, $offset, 64);
            $low = ($low + 1) & 0xffffffff;
            $high = ($high + (int) ($low === 0)) & 0xffffffff;
            $offset += 64;
        } while ($offset < $mlen);
        try {
            ParagonIE_Sodium_Compat::memzero($block);
            ParagonIE_Sodium_Compat::memzero($kcopy);
        } catch (SodiumException) {
            $block = null;
            $kcopy = null;
        }

        return $c;
    }

    /**
     * @internal You should not use this directly from another application
     *
     * @param string $message
     * @param string $nonce
     * @param string $key
     * @return string
     * @throws SodiumException
     * @throws TypeError
     */
    public static function salsa20_xor(
        #[SensitiveParameter]
        string $message,
        string $nonce,
        #[SensitiveParameter]
        string $key
    ): string {
        return self::xorStrings(
            $message,
            self::salsa20(
                self::strlen($message),
                $nonce,
                $key
            )
        );
    }

    /**
     * @internal You should not use this directly from another application
     *
     * @param int $u
     * @param int $c
     * @return int
     */
    public static function rotate(int $u, int $c): int
    {
        $u &= 0xffffffff;
        $c %= 32;
        return (0xffffffff & (
                ($u << $c)
                    |
                ($u >> (32 - $c))
            )
        );
    }
}
