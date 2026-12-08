<?php

/**
 * @internal
 * @psalm-suppress PossiblyUnusedMethod
 */
final class ParagonIE_Sodium_Core_MLDSA_Field
{
    public const Q = 8380417;
    public const D = 13;

    public static function newFromSymmetric(int $x): int
    {
        $mask = $x >> 63; // -1 if negative, 0 if non-negative
        return $x + ($mask & self::Q);
    }

    public static function reduceOnce(int $r): int
    {
        $r -= self::Q;
        return $r + (($r >> 63) & self::Q);
    }

    public static function add(int $a, int $b): int
    {
        return self::reduceOnce($a + $b);
    }

    public static function sub(int $a, int $b): int
    {
        return self::reduceOnce($a - $b + self::Q);
    }

    public static function neg(int $a): int
    {
        return self::reduceOnce(self::Q - $a);
    }

    public static function mul(int $a, int $b): int
    {
        $x = $a * $b;

        // For field elements, 0 <= x < Q^2 < 2^46.
        // Split x into two 23-bit limbs to compute floor(x * mu / 2^46)
        // using products that fit in a signed 64-bit integer.
        // mu = floor(2^46 / Q).
        $mu = 8396807;
        $lo = $x & 0x7fffff;
        $hi = $x >> 23;
        $quotient = (($hi * $mu) + (($lo * $mu) >> 23)) >> 23;
        // The reciprocal approximation understates x / Q by at most x / 2^46 < 1.
        // The remainder is therefore in [0, 2Q).
        return self::reduceOnce($x - $quotient * self::Q);
    }

    /**
     * @throws SodiumException
     */
    public static function div(int $numerator, int $denominator): array
    {
        $reciprocals = [
            95232  => 193703209779376,
            261888 => 70368744177664,
            190464 => 96851604889688,
            523776 => 35184372088832,
        ];

        if (!isset($reciprocals[$denominator])) {
            throw new SodiumException('invalid reciprocal');
        }
        $quo = self::mul64hi($numerator, $reciprocals[$denominator]);
        $r   = $numerator - $quo * $denominator;
        for ($i = 0; $i < 2; $i++) {
            [$quo, $r] = self::barrettCorrectDiv($quo, $r, $denominator);
        }
        return [$quo, $r];
    }

    /**
     * FIPS 204 Algorithm 35
     */
    public static function power2round(int $a): array
    {
        $r0 = $a & ((1 << self::D) - 1);
        $threshold = (1 << (self::D - 1));
        $mask = (($threshold - $r0) >> 63);

        // $adjustment = $mask & (1 << self::D);
        $r0 -= $mask & (1 << self::D);
        $r1 = ($a - $r0) >> self::D;
        return [$r1, $r0];
    }

    /**
     * FIPS 204, Algorithm 36
     *
     * @throws SodiumException
     */
    public static function decompose(int $a, int $gamma2): array
    {
        $rPlus = $a & 0xFFFFFFFF;
        $twoGamma2 = $gamma2 << 1;

        // These are floor(2^33 / (2 * gamma2)) for the supported divisors.
        // The biased input is below 2^33, so the quotient estimate is at most one low.
        $reciprocal = match ($twoGamma2) {
            95232 => 90200,
            261888 => 32800,
            190464 => 45100,
            523776 => 16400,
            default => throw new SodiumException('invalid reciprocal'),
        };
        // The bias rounds up only when the unreduced remainder exceeds gamma2.
        $quotient = (($rPlus + $gamma2 - 1) * $reciprocal) >> 33;
        $r0 = $rPlus - $quotient * $twoGamma2;
        // Correct an underestimate to put r0 in (-gamma2, gamma2].
        $roundUp = ($gamma2 - $r0) >> 63;
        $quotient += $roundUp & 1;
        $r0 -= $roundUp & $twoGamma2;

        // When the rounded multiple is Q - 1, use high bits 0 and decrement r0.
        $diff = $rPlus - $r0 - (self::Q - 1);
        $normal = ($diff | -$diff) >> 63;
        return [$quotient & $normal, $r0 - (~$normal & 1)];
    }

    /**
     * FIPS 204, Algorithm 37
     *
     * @throws SodiumException
     */
    public static function highBits(int $a, int $gamma2): int
    {
        [$r1, ] = self::decompose($a, $gamma2);
        return $r1;
    }

    /**
     * FIPS 204, Algorithm 38
     *
     * @throws SodiumException
     */
    public static function lowBits(int $a, int $gamma2): int
    {
        [, $r0] = self::decompose($a, $gamma2);
        return $r0;
    }

    public static function infinityNorm(int $a): int
    {
        $left = $a;
        $right = self::reduceOnce(self::Q - $a);
        return $right ^ ((($left - $right) >> 31) & ($left ^ $right));
    }

    /**
     * Multiply $a * $b, returning only the upper 64 bits
     *
     * @param int $a
     * @param int $b
     * @return int
     */
    public static function mul64hi(int $a, int $b): int
    {
        $M21 = 0x1FFFFF;
        $M22 = 0x3FFFFF;

        $a0 = $a & $M21;
        $a1 = ($a >> 21) & $M21;
        $a2 = ($a >> 42) & $M22;

        $b0 = $b & $M21;
        $b1 = ($b >> 21) & $M21;
        $b2 = ($b >> 42) & $M22;

        $c0 =  $a0 * $b0;
        $c1 =  $a0 * $b1 + $a1 * $b0;
        $c2 =  $a0 * $b2 + $a1 * $b1 + $a2 * $b0;
        $c3 =  $a1 * $b2 + $a2 * $b1;
        $c4 =  $a2 * $b2;

        $c1 += $c0 >> 21;
        $c2 += $c1 >> 21;
        $c3 += $c2 >> 21;
        $c4 += $c3 >> 21;

        return (($c3 & $M21) >> 1) + (($c4 & $M21) << 20) + (($c4 >> 21)  << 41);
    }

    public static function barrettCorrectDiv(int $quo, int $r, int $d): array
    {
        $newR = $r - $d;
        // $correction = ($r >= $d) ? 1 : 0;
        $correction = (($d - $r - 1) >> 63) & 1;
        $mask = -$correction;
        $quo += $mask & 1;
        $r   = $r ^ ($mask & ($newR ^ $r));
        return [$quo, $r];
    }

    public static function symmetric(int $a): int
    {
        static $q2 = (self::Q - 1) >> 1;
        // if ($a > $q2) {
        //     $a -= $q;
        // }
        $mask = ($q2 - $a) >> 63;
        return self::reduceonce($a - (self::Q & $mask));
    }

    /**
     * FIPS 204, Algorithm 39
     *
     * @throws SodiumException
     */
    public static function makeHint(int $z, int $r, int $gamma2): int
    {
        $r1 = self::highBits($r, $gamma2);
        $v1 = self::highBits(self::add($r, self::newFromSymmetric($z)), $gamma2);
        $difference = $r1 ^ $v1;
        return (($difference | -$difference) >> 31) & 1;
    }
}
