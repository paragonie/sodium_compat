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
        // Add the low halves first, then carry into the high halves.
        $low = $v[1] + $v[3];
        $v[0] = ($v[0] + $v[2] + ($low >> 32)) & 0xffffffff;
        $v[1] = $low & 0xffffffff;
        $hi = $v[2] & 0xffffffff;
        $low = $v[3] & 0xffffffff;
        $v[2] = ((($hi << 13) | ($low >> 19)) & 0xffffffff) ^ $v[0];
        $v[3] = ((($low << 13) | ($hi >> 19)) & 0xffffffff) ^ $v[1];
        $hi = $v[0];
        $v[0] = $v[1];
        $v[1] = $hi;

        $low = $v[5] + $v[7];
        $v[4] = ($v[4] + $v[6] + ($low >> 32)) & 0xffffffff;
        $v[5] = $low & 0xffffffff;
        $hi = $v[6] & 0xffffffff;
        $low = $v[7] & 0xffffffff;
        $v[6] = ((($hi << 16) | ($low >> 16)) & 0xffffffff) ^ $v[4];
        $v[7] = ((($low << 16) | ($hi >> 16)) & 0xffffffff) ^ $v[5];

        $low = $v[1] + $v[7];
        $v[0] = ($v[0] + $v[6] + ($low >> 32)) & 0xffffffff;
        $v[1] = $low & 0xffffffff;
        $hi = $v[6] & 0xffffffff;
        $low = $v[7] & 0xffffffff;
        $v[6] = ((($hi << 21) | ($low >> 11)) & 0xffffffff) ^ $v[0];
        $v[7] = ((($low << 21) | ($hi >> 11)) & 0xffffffff) ^ $v[1];

        $low = $v[5] + $v[3];
        $v[4] = ($v[4] + $v[2] + ($low >> 32)) & 0xffffffff;
        $v[5] = $low & 0xffffffff;
        $hi = $v[2] & 0xffffffff;
        $low = $v[3] & 0xffffffff;
        $v[2] = ((($hi << 17) | ($low >> 15)) & 0xffffffff) ^ $v[4];
        $v[3] = ((($low << 17) | ($hi >> 15)) & 0xffffffff) ^ $v[5];
        $hi = $v[4];
        $v[4] = $v[5];
        $v[5] = $hi;

        return $v;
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
        // v0 => $v[0], $v[1]
        // v1 => $v[2], $v[3]
        // v2 => $v[4], $v[5]
        // v3 => $v[6], $v[7]

        # u64 k0 = LOAD64_LE( k );
        # u64 k1 = LOAD64_LE( k + 8 );
        $k = [
            self::load_4(self::substr($key, 4, 4)),
            self::load_4(self::substr($key, 0, 4)),
            self::load_4(self::substr($key, 12, 4)),
            self::load_4(self::substr($key, 8, 4))
        ];
        // k0 => $k[0], $k[1]
        // k1 => $k[2], $k[3]

        # v3 ^= k1;
        $v[6] ^= $k[2];
        $v[7] ^= $k[3];
        # v2 ^= k0;
        $v[4] ^= $k[0];
        $v[5] ^= $k[1];
        # v1 ^= k1;
        $v[2] ^= $k[2];
        $v[3] ^= $k[3];
        # v0 ^= k0;
        $v[0] ^= $k[0];
        $v[1] ^= $k[1];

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

        /** @var array<int, int> $tail */
        $tail = unpack('V2', str_pad(self::substr($in, $offset), 8, "\0"));
        $tailHigh = $tail[2] | (($inlen & 0xff) << 24);
        $tailLow = $tail[1];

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
        return  self::store32_le($v[1] ^ $v[3] ^ $v[5] ^ $v[7]) .
            self::store32_le($v[0] ^ $v[2] ^ $v[4] ^ $v[6]);
    }
}
