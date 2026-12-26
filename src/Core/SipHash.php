<?php
declare(strict_types=1);

if (class_exists('ParagonIE_Sodium_Core_SipHash', false)) {
    return;
}

/**
 * Class ParagonIE_SodiumCompat_Core_SipHash
 *
 * Only uses 32-bit arithmetic, while the original SipHash used 64-bit integers
 */
class ParagonIE_Sodium_Core_SipHash extends ParagonIE_Sodium_Core_Util
{
    /**
     * @internal You should not use this directly from another application
     *
     * @param int[] $v
     * @return int[]
     *
     */
    public static function sipRound(array $v): array
    {
        [$v0, $v1, $v2, $v3, $v4, $v5, $v6, $v7] = $v;
        // Add the low halves first, then carry into the high halves.
        $low = $v1 + $v3;
        $v0 = ($v0 + $v2 + ($low >> 32)) & 0xffffffff;
        $v1 = $low & 0xffffffff;
        $hi = $v2 & 0xffffffff;
        $low = $v3 & 0xffffffff;
        $v2 = ((($hi << 13) | ($low >> 19)) & 0xffffffff) ^ $v0;
        $v3 = ((($low << 13) | ($hi >> 19)) & 0xffffffff) ^ $v1;
        $hi = $v0;
        $v0 = $v1;
        $v1 = $hi;

        $low = $v5 + $v7;
        $v4 = ($v4 + $v6 + ($low >> 32)) & 0xffffffff;
        $v5 = $low & 0xffffffff;
        $hi = $v6 & 0xffffffff;
        $low = $v7 & 0xffffffff;
        $v6 = ((($hi << 16) | ($low >> 16)) & 0xffffffff) ^ $v4;
        $v7 = ((($low << 16) | ($hi >> 16)) & 0xffffffff) ^ $v5;

        $low = $v1 + $v7;
        $v0 = ($v0 + $v6 + ($low >> 32)) & 0xffffffff;
        $v1 = $low & 0xffffffff;
        $hi = $v6 & 0xffffffff;
        $low = $v7 & 0xffffffff;
        $v6 = ((($hi << 21) | ($low >> 11)) & 0xffffffff) ^ $v0;
        $v7 = ((($low << 21) | ($hi >> 11)) & 0xffffffff) ^ $v1;

        $low = $v5 + $v3;
        $v4 = ($v4 + $v2 + ($low >> 32)) & 0xffffffff;
        $v5 = $low & 0xffffffff;
        $hi = $v2 & 0xffffffff;
        $low = $v3 & 0xffffffff;
        $v2 = ((($hi << 17) | ($low >> 15)) & 0xffffffff) ^ $v4;
        $v3 = ((($low << 17) | ($hi >> 15)) & 0xffffffff) ^ $v5;
        $hi = $v4;
        $v4 = $v5;
        $v5 = $hi;

        return [$v0, $v1, $v2, $v3, $v4, $v5, $v6, $v7];
    }

    /**
     * Add two 32 bit integers representing a 64-bit integer.
     *
     * @internal You should not use this directly from another application
     *
     * @param int[] $a
     * @param int[] $b
     * @return array<int, mixed>
     */
    public static function add(array $a, array $b): array
    {
        /** @var int $x1 */
        $x1 = $a[1] + $b[1];
        /** @var int $c */
        $c = $x1 >> 32; // Carry if ($a + $b) > 0xffffffff
        /** @var int $x0 */
        $x0 = $a[0] + $b[0] + $c;
        return [
            $x0 & 0xffffffff,
            $x1 & 0xffffffff
        ];
    }

    /**
     * @internal You should not use this directly from another application
     *
     * @param int $int0
     * @param int $int1
     * @param int $c
     * @return array<int, mixed>
     */
    public static function rotl_64(int $int0, int $int1, int $c): array
    {
        $int0 &= 0xffffffff;
        $int1 &= 0xffffffff;
        $c &= 63;
        if ($c === 32) {
            return [$int1, $int0];
        }
        if ($c > 31) {
            $tmp = $int1;
            $int1 = $int0;
            $int0 = $tmp;
            $c &= 31;
        }
        if ($c === 0) {
            return [$int0, $int1];
        }
        return [
            0xffffffff & (
                ($int0 << $c)
                    |
                ($int1 >> (32 - $c))
            ),
            0xffffffff & (
                ($int1 << $c)
                    |
                ($int0 >> (32 - $c))
            ),
        ];
    }

    /**
     * Implements Siphash-2-4 using only 32-bit numbers.
     *
     * When we split an int into two, the higher bits go to the lower index.
     * e.g. 0xDEADBEEFAB10C92D becomes [
     *     0 => 0xDEADBEEF,
     *     1 => 0xAB10C92D
     * ].
     *
     * @internal You should not use this directly from another application
     *
     * @param string $in
     * @param string $key
     * @return string
     * @throws SodiumException
     * @throws TypeError
     *
     * @psalm-suppress PossiblyUndefinedArrayOffset
     */
    public static function sipHash24(
        #[SensitiveParameter]
        string $in,
        #[SensitiveParameter]
        string $key
    ): string {
        $inlen = self::strlen($in);

        # /* "somepseudorandomlygeneratedbytes" */
        # u64 v0 = 0x736f6d6570736575ULL;
        # u64 v1 = 0x646f72616e646f6dULL;
        # u64 v2 = 0x6c7967656e657261ULL;
        # u64 v3 = 0x7465646279746573ULL;
        if (strlen($key) < 16) {
            throw new RangeException('Key must be at least 16 bytes long');
        }
        /** @var array<int, int> $keyWords */
        $keyWords = unpack('V4', $key);
        [, $lo0, $hi0, $lo1, $hi1] = $keyWords;
        unset($keyWords);
        $v = [
            0x736f6d65 ^ $hi0, 0x70736575 ^ $lo0,
            0x646f7261 ^ $hi1, 0x6e646f6d ^ $lo1,
            0x6c796765 ^ $hi0, 0x6e657261 ^ $lo0,
            0x74656462 ^ $hi1, 0x79746573 ^ $lo1
        ];
        $offset = 0;
        for (; $offset + 8 <= $inlen; $offset += 8) {
            /** @var array<int, int> $words */
            $words = unpack('V2', $in, $offset);
            $v[6] ^= $words[2];
            $v[7] ^= $words[1];
            $v = self::sipRound(self::sipRound($v));
            $v[0] ^= $words[2];
            $v[1] ^= $words[1];
        }

        $tailHigh = ($inlen & 0xff) << 24;
        $tailLow = 0;
        if ($offset < $inlen) {
            /** @var array<int, int> $tail */
            $tail = unpack('V2', str_pad(substr($in, $offset), 8, "\0"));
            $tailHigh |= $tail[2];
            $tailLow = $tail[1];
        }

        # v3 ^= b;
        $v[6] ^= $tailHigh;
        $v[7] ^= $tailLow;

        # SIPROUND;
        # SIPROUND;
        $v = self::sipRound($v);
        $v = self::sipRound($v);

        # v0 ^= b;
        $v[0] ^= $tailHigh;
        $v[1] ^= $tailLow;

        // Flip the lower 8 bits of v2 which is ($v[4], $v[5]) in our implementation
        # v2 ^= 0xff;
        $v[5] ^= 0xff;

        # SIPROUND;
        # SIPROUND;
        # SIPROUND;
        # SIPROUND;
        $v = self::sipRound(self::sipRound(self::sipRound(self::sipRound($v))));

        # b = v0 ^ v1 ^ v2 ^ v3;
        # STORE64_LE( out, b );
        return pack('V2', $v[1] ^ $v[3] ^ $v[5] ^ $v[7], $v[0] ^ $v[2] ^ $v[4] ^ $v[6]);
    }
}
