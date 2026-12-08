<?php

/**
 * @internal
 * @psalm-suppress PossiblyUnusedMethod
 */
final class ParagonIE_Sodium_Core_MLDSA_Operations
{
    // Precomputed, but only 1..255 are used.
    public const ZETAS = [
        0, 4808194, 3765607, 3761513, 5178923, 5496691, 5234739, 5178987,
        7778734, 3542485, 2682288, 2129892, 3764867, 7375178, 557458, 7159240,
        5010068, 4317364, 2663378, 6705802, 4855975, 7946292, 676590, 7044481,
        5152541, 1714295, 2453983, 1460718, 7737789, 4795319, 2815639, 2283733,
        3602218, 3182878, 2740543, 4793971, 5269599, 2101410, 3704823, 1159875,
        394148, 928749, 1095468, 4874037, 2071829, 4361428, 3241972, 2156050,
        3415069, 1759347, 7562881, 4805951, 3756790, 6444618, 6663429, 4430364,
        5483103, 3192354, 556856, 3870317, 2917338, 1853806, 3345963, 1858416,
        3073009, 1277625, 5744944, 3852015, 4183372, 5157610, 5258977, 8106357,
        2508980, 2028118, 1937570, 4564692, 2811291, 5396636, 7270901, 4158088,
        1528066, 482649, 1148858, 5418153, 7814814, 169688, 2462444, 5046034,
        4213992, 4892034, 1987814, 5183169, 1736313, 235407, 5130263, 3258457,
        5801164, 1787943, 5989328, 6125690, 3482206, 4197502, 7080401, 6018354,
        7062739, 2461387, 3035980, 621164, 3901472, 7153756, 2925816, 3374250,
        1356448, 5604662, 2683270, 5601629, 4912752, 2312838, 7727142, 7921254,
        348812, 8052569, 1011223, 6026202, 4561790, 6458164, 6143691, 1744507,
        1753, 6444997, 5720892, 6924527, 2660408, 6600190, 8321269, 2772600,
        1182243, 87208, 636927, 4415111, 4423672, 6084020, 5095502, 4663471,
        8352605, 822541, 1009365, 5926272, 6400920, 1596822, 4423473, 4620952,
        6695264, 4969849, 2678278, 4611469, 4829411, 635956, 8129971, 5925040,
        4234153, 6607829, 2192938, 6653329, 2387513, 4768667, 8111961, 5199961,
        3747250, 2296099, 1239911, 4541938, 3195676, 2642980, 1254190, 8368000,
        2998219, 141835, 8291116, 2513018, 7025525, 613238, 7070156, 6161950,
        7921677, 6458423, 4040196, 4908348, 2039144, 6500539, 7561656, 6201452,
        6757063, 2105286, 6006015, 6346610, 586241, 7200804, 527981, 5637006,
        6903432, 1994046, 2491325, 6987258, 507927, 7192532, 7655613, 6545891,
        5346675, 8041997, 2647994, 3009748, 5767564, 4148469, 749577, 4357667,
        3980599, 2569011, 6764887, 1723229, 1665318, 2028038, 1163598, 5011144,
        3994671, 8368538, 7009900, 3020393, 3363542, 214880, 545376, 7609976,
        3105558, 7277073, 508145, 7826699, 860144, 3430436, 140244, 6866265,
        6195333, 3123762, 2358373, 6187330, 5365997, 6663603, 2926054, 7987710,
        8077412, 3531229, 4405932, 4606686, 1900052, 7598542, 1054478, 7648983
    ];

    /**
     * @throws SodiumException
     */
    public static function H(string $str, int $bytes): string
    {
        return ParagonIE_Sodium_Core_Keccak::shake256()
            ->absorb($str)
            ->squeeze($bytes);
    }

    /**
     * FIPS 204, Algorithm 14
     */
    public static function fromThreeBytes(int $b0, int $b1, int $b2): ?int
    {
        $bp2 = ($b2 & 0x7f);
        $z = ($bp2 << 16) | ($b1 << 8) | ($b0);

        $invalid = (ParagonIE_Sodium_Core_MLDSA_Field::Q - ($z + 1)) >> 63;
        if ($invalid !== 0) {
            return null;
        }
        return ParagonIE_Sodium_Core_MLDSA_Field::reduceOnce($z);
    }

    /**
     * FIPS 204, Algorithm 15
     */
    public static function fromHalfByte(int $eta, int $b): ?int
    {
        if ($eta === 2 && $b < 15) {
            return ParagonIE_Sodium_Core_MLDSA_Field::newFromSymmetric(2 - ($b - (($b * 205) >> 10) * 5));
        } elseif ($eta === 4 && $b < 9) {
            return ParagonIE_Sodium_Core_MLDSA_Field::newFromSymmetric(4 - $b);
        }
        return null;
    }

    /**
     * FIPS 204, Algorithm 16
     */
    public static function simpleBitPack(ParagonIE_Sodium_Core_MLDSA_Ring $w, int $k): array
    {
        return self::packCoefficients($w, $k, 0, 1);
    }

    /**
     * FIPS 204, Algorithm 17
     */
    public static function bitPack(ParagonIE_Sodium_Core_MLDSA_Ring $w, int $k): array
    {
        return self::packCoefficients($w, $k + 1, 1 << $k, -1);
    }

    /**
     * @return list<int>
     */
    private static function packCoefficients(
        ParagonIE_Sodium_Core_MLDSA_Ring $w,
        int $width,
        int $base,
        int $sign
    ): array {
        $coeffs = $w->toArray();
        $bytes = [];
        $mask = (1 << $width) - 1;
        $buffer = 0;
        $bits = 0;
        // ML-DSA-44 coefficients use at most 18 bits, with up to 7 pending bits.
        // The least significant bits are emitted first.
        // width, base and sign are public encoding parameters, not coefficients.
        for ($i = 0; $i < 256; ++$i) {
            // This branches, but $sign is a public input:
            $value = ($sign === 1
                    ? $base + $coeffs[$i]
                    : $base - $coeffs[$i]
                ) & $mask;
            $buffer |= $value << $bits;
            $bits += $width;
            while ($bits >= 8) {
                $bytes[] = $buffer & 0xff;
                $buffer >>= 8;
                $bits -= 8;
            }
        }
        return $bytes;
    }

    /**
     * @param int[] $bytes
     */
    private static function unpackCoefficients(
        array $bytes,
        int $width,
        int $base,
        int $sign
    ): ParagonIE_Sodium_Core_MLDSA_Ring {
        $coeffs = [];
        $mask = (1 << $width) - 1;
        $buffer = 0;
        $bits = 0;
        $offset = 0;
        for ($i = 0; $i < 256; ++$i) {
            while ($bits < $width) {
                $buffer |= ($bytes[$offset++] & 0xff) << $bits;
                $bits += 8;
            }
            // The branch selects a public encoding format; it does not inspect a coefficient.
            $value = $buffer & $mask;
            $coeffs[$i] = $sign === 1 ? $base + $value : $base - $value;
            $buffer >>= $width;
            $bits -= $width;
        }
        return new ParagonIE_Sodium_Core_MLDSA_Ring(...$coeffs);
    }

    /**
     * FIPS 204, Algorithm 18
     */
    public static function simpleBitUnpack(array $b, int $k): ParagonIE_Sodium_Core_MLDSA_Ring
    {
        return self::unpackCoefficients($b, $k, 0, 1);
    }

    /**
     * FIPS 204, Algorithm 19
     */
    public static function bitUnpack(array $v, int $k): ParagonIE_Sodium_Core_MLDSA_Ring
    {
        return self::unpackCoefficients($v, $k + 1, 1 << $k, -1);
    }

    /**
     * FIPS 20, Algorithm 20
     *
     * This does not need to be constant-time; hints are public
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $h
     * @return int[]
     */
    public static function hintBitPack(ParagonIE_Sodium_Core_MLDSA_Params $params, array $h): array
    {
        $omega = $params->omega();
        $k = count($h);
        $y = array_fill(0, $k + $omega, 0);
        $index = 0;
        for ($i = 0; $i < $k; ++$i) {
            $ha = $h[$i]->toArray();
            for ($j = 0; $j < 256; ++$j) {
                if ($ha[$j] === 1) {
                    $y[$index] = $j & 0xff;
                    ++$index;
                }
            }
            $y[$omega + $i] = $index & 0xff;
        }
        return $y;
    }

    /**
     * FIPS 204, Algorithm 21
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param int[] $y
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     *
     * @throws SodiumException
     */
    public static function hintBitUnpack(ParagonIE_Sodium_Core_MLDSA_Params $params, array $y): array
    {
        $omega = $params->omega();
        $k = $params->k();
        $h = [];
        $index = 0;
        for ($i = 0; $i < $k; ++$i) {
            $h[$i] = ParagonIE_Sodium_Core_MLDSA_Ring::zero();
            if ($y[$omega + $i] < $index || $y[$omega + $i] > $omega) {
                throw new SodiumException("hintBitUnpack: malformed input");
            }
            $first = $index;
            while ($index < $y[$omega + $i]) {
                if ($index > $first) {
                    if ($y[$index - 1] >= $y[$index]) {
                        throw new SodiumException("hintBitUnpack: malformed input");
                    }
                }
                $h[$i]->{'c' . $y[$index]} = 1;
                ++$index;
            }
        }
        for ($i = $index; $i < $omega; ++$i) {
            if ($y[$i] != 0) {
                throw new SodiumException("hintBitUnpack: malformed input");
            }
        }
        return $h;
    }

    /**
     * FIPS 204, Algorithm 22
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param string $rho
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $t1
     * @return string
     */
    public static function pkEncode(ParagonIE_Sodium_Core_MLDSA_Params $params, string $rho, array $t1): string
    {
        $k = $params->k();
        $pk = $rho;
        for ($i = 0; $i < $k; ++$i) {
            $pk .= ParagonIE_Sodium_Core_PQUtil::intArrayToString(self::simpleBitPack($t1[$i], 10));
        }
        return $pk;
    }

    /**
     * FIPS 204, Algorithm 23
     *
     * @throws SodiumException
     */
    public static function pkDecode(ParagonIE_Sodium_Core_MLDSA_Params $params, string $publicKey): array
    {
        if (strlen($publicKey) !== $params->publicKeySize()) {
            throw new SodiumException("invalid public key size");
        }
        $rho = substr($publicKey, 0, 32);
        $z = substr($publicKey, 32);

        $k = $params->k();
        $t1 = [];
        $elemLen = 320;
        for ($i = 0; $i < $k; ++$i) {
            $b = ParagonIE_Sodium_Core_PQUtil::stringtoIntArray(substr($z, 0, $elemLen));
            $t1[$i] = ParagonIE_Sodium_Core_MLDSA_Ring::fromSymmetric(
                self::simpleBitUnpack($b, 10)
            );
            $z = substr($z,  $elemLen);
        }
        return [$rho, $t1];
    }

    /**
     * FIPS 204, Algorithm 28
     */
    public static function w1Encode(ParagonIE_Sodium_Core_MLDSA_Params $params, array $w1): string
    {
        $k = $params->k();
        $w = '';
        $b = $params->w1bits();
        for ($i = 0; $i < $k; ++$i) {
            $packed = self::simpleBitPack($w1[$i], $b);
            $w .= ParagonIE_Sodium_Core_PQUtil::intArrayToString($packed);
        }
        return $w;
    }

    /**
     * FIPS 204, Algorithm 29
     *
     * @throws SodiumException
     */
    public static function sampleInBall(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        string $seed
    ): ParagonIE_Sodium_Core_MLDSA_Ring {
        $ctx = ParagonIE_Sodium_Core_Keccak::shake256();
        $ctx->absorb($seed);
        $buf = $ctx->squeeze(256);
        $bufLen = 256;
        $bufIdx = 0;

        $s = [];
        for ($k = 0; $k < 8; $k++) {
            $s[$k] = ParagonIE_Sodium_Core_Util::chrToInt($buf[$bufIdx++]);
        }

        $c = ParagonIE_Sodium_Core_MLDSA_Ring::zero();
        $tau = $params->tau();
        for ($i = 256 - $tau; $i < 256; ++$i) {
            do {
                if ($bufIdx >= $bufLen) {
                    $buf .= $ctx->squeeze(136);
                    $bufLen += 136;
                }
                $j0 = ParagonIE_Sodium_Core_Util::chrToInt($buf[$bufIdx++]);
            } while ($j0 > $i);
            $c[$i] = $c[$j0];

            $idx = $i + $tau - 256;
            $h = ($s[$idx >> 3] >> ($idx & 7) & 1);
            $c[$j0] = 1 - ($h << 1);
        }
        return $c;
    }

    /**
     * FIPS 204, Algorithm 30
     *
     * The matrix seed is public. Keep byte conversion through the shared helper.
     *
     * @throws SodiumException
     */
    public static function rejNttPoly(string $seed): ParagonIE_Sodium_Core_MLDSA_Ntt
    {
        $ctx = ParagonIE_Sodium_Core_Keccak::shake128();
        $ctx->absorb($seed);
        $buf = $ctx->squeeze(840);
        $bufLen = 840;
        $bufIdx = 0;
        $a_hat = ParagonIE_Sodium_Core_MLDSA_Ntt::zero();
        for ($j = 0; $j < 256; ++$j) {
            do {
                if ($bufIdx + 3 > $bufLen) {
                    $buf .= $ctx->squeeze(168);
                    $bufLen += 168;
                }
                $tmp = ParagonIE_Sodium_Core_Util::chrToInt($buf[$bufIdx])
                    | (ParagonIE_Sodium_Core_Util::chrToInt($buf[$bufIdx + 1]) << 8)
                    | ((ParagonIE_Sodium_Core_Util::chrToInt($buf[$bufIdx + 2]) & 0x7f) << 16);
                $bufIdx += 3;
            } while ($tmp >= ParagonIE_Sodium_Core_MLDSA_Field::Q);
            $a_hat[$j] = $tmp;
        }
        return $a_hat;
    }

    /**
     * FIPS 204, Algorithm 31
     *
     * @throws SodiumException
     */
    public static function rejBoundedPoly(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        string $seed
    ): ParagonIE_Sodium_Core_MLDSA_Ring {
        $ctx = ParagonIE_Sodium_Core_Keccak::shake256();
        $ctx->absorb($seed);
        $buf = $ctx->squeeze(272);
        $bufLen = 272;
        $bufIdx = 0;
        $a = ParagonIE_Sodium_Core_MLDSA_Ring::zero();
        $j = 0;
        $eta = $params->eta();
        while ($j < 256) {
            if ($bufIdx >= $bufLen) {
                $buf .= $ctx->squeeze(136);
                $bufLen += 136;
            }
            $ord = ParagonIE_Sodium_Core_PQUtil::chrToInt($buf[$bufIdx++]);
            $z0 = self::fromHalfByte($eta, $ord & 0xf);
            if (!is_null($z0)) {
                $a->{'c' . $j} = $z0;
                ++$j;
            }
            $z1 = self::fromHalfByte($eta, ($ord >> 4) & 0xf);
            if (!is_null($z1) && $j < 256) {
                $a->{'c' . $j} = $z1;
                ++$j;
            }
        }
        return $a;
    }

    /**
     * FIPS 204, Algorithm 32
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param string $rho
     * @return ParagonIE_Sodium_Core_MLDSA_Ntt[][]
     *
     * @throws SodiumException
     */
    public static function expandA(ParagonIE_Sodium_Core_MLDSA_Params $params, string $rho): array
    {
        $k = $params->k();
        $l = $params->l();
        $A_hat = [];
        for ($r = 0; $r < $k; ++$r) {
            $A_hat[$r] = [];
            for ($s = 0; $s < $l; ++$s) {
                $rho_hat = $rho . pack('C', $s) . pack('C', $r);
                $A_hat[$r][$s] = self::rejNttPoly($rho_hat);
            }
        }
        return $A_hat;
    }

    /**
     * FIPS 204, Algorithm 33
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param string $rho
     * @return array{0: ParagonIE_Sodium_Core_MLDSA_Ring[], 1: ParagonIE_Sodium_Core_MLDSA_Ring[]}
     * @throws SodiumException
     */
    public static function expandS(ParagonIE_Sodium_Core_MLDSA_Params $params, string $rho): array
    {
        $k = $params->k();
        $l = $params->l();
        $s1 = [];
        for ($r = 0; $r < $l; ++$r) {
            $s1[$r] = self::rejBoundedPoly($params, $rho . pack('v', $r));
        }
        $s2 = [];
        for ($r = 0; $r < $k; ++$r) {
            $s2[$r] = self::rejBoundedPoly($params, $rho . pack('v', $r + $l));
        }
        return [$s1, $s2];
    }

    /**
     * FIPS 204, Algorithm 34
     * @throws SodiumException
     */
    public static function expandMask(ParagonIE_Sodium_Core_MLDSA_Params $params, string $rho, int $mu): array
    {
        $l = $params->l();
        $c = $params->logGamma1() + 1;
        $y = [];
        $logGamma1 = $params->logGamma1();
        for ($r = 0; $r < $l; ++$r) {
            $rhoPrime = $rho . pack('v', $mu + $r);
            $v = ParagonIE_Sodium_Core_PQUtil::stringtoIntArray(self::H($rhoPrime, $c << 5));
            $y[$r] = self::bitUnpack($v, $logGamma1);
        }
        return $y;
    }

    /**
     * FIPS 204, Algorithm 39
     *
     * @throws SodiumException
     * @psalm-suppress PossiblyUnusedMethod
     */
    public static function makeHint(int $z, int $r, int $gamma2): int
    {
        return ParagonIE_Sodium_Core_MLDSA_Field::makeHint($z, $r, $gamma2);
    }

    /**
     * FIPS 204, Algorithm 40
     *
     * This does not need to be constant-time, as it's only used in verification.
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $h
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $r
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     *
     * @throws SodiumException
     */
    public static function useHintVec(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        array $h,
        array $r
    ): array {
        $g2 = $params->gamma2();
        $m = 44;
        $k = $params->k();
        $v = [];
        for ($i = 0; $i < $k; ++$i) {
            $ha = $h[$i]->toArray();
            $ra = $r[$i]->toArray();
            $va = [];
            for ($j = 0; $j < 256; ++$j) {
                [$r1, $r0] = ParagonIE_Sodium_Core_MLDSA_Field::decompose($ra[$j], $g2);
                if ($ha[$j] === 1) {
                    $va[$j] = $r0 > 0
                        ? ($r1 + 1) % $m
                        : ($r1 - 1 + $m) % $m;
                } else {
                    $va[$j] = $r1;
                }
            }
            $v[$i] = new ParagonIE_Sodium_Core_MLDSA_Ring(...$va);
        }
        return $v;
    }

    /**
     * FIPS 204, Algorithm 41
     */
    public static function ntt(ParagonIE_Sodium_Core_MLDSA_Ring $w): ParagonIE_Sodium_Core_MLDSA_Ntt
    {
        $c = $w->toArray();
        $q = ParagonIE_Sodium_Core_MLDSA_Field::Q;
        $m = 0;
        for ($len = 128; $len >= 1; $len >>= 1) {
            for ($start = 0; $start < 256; $start += $len << 1) {
                $z = self::ZETAS[++$m];
                $end = $start + $len;
                for ($j = $start; $j < $end; ++$j) {
                    $jl = $j + $len;
                    $t = ParagonIE_Sodium_Core_MLDSA_Field::mul($c[$jl], $z);
                    $u = $c[$j];
                    // Restore the canonical representative with a masked add-back.
                    $diff = $u - $t;
                    $sum = $u + $t - $q;
                    $c[$jl] = $diff + (($diff >> 63) & $q);
                    $c[$j] = $sum + (($sum >> 63) & $q);
                }
            }
        }
        return new ParagonIE_Sodium_Core_MLDSA_Ntt(...$c);
    }

    /**
     * FIPS 204, Algorithm 42
     */
    public static function inverseNtt(ParagonIE_Sodium_Core_MLDSA_Ntt $wh): ParagonIE_Sodium_Core_MLDSA_Ring
    {
        $c = $wh->toArray();
        $q = ParagonIE_Sodium_Core_MLDSA_Field::Q;
        $m = 256;
        for ($len = 1; $len < 256; $len <<= 1) {
            for ($start = 0; $start < 256; $start += $len << 1) {
                // ZETAS[1..255] are nonzero field elements.
                --$m;
                /** @var int<1, 255> $m */
                $z = $q - self::ZETAS[$m];
                $end = $start + $len;
                for ($j = $start; $j < $end; ++$j) {
                    $jl = $j + $len;
                    $u = $c[$j];
                    $v = $c[$jl];
                    $diff = $u - $v;
                    $sum = $u + $v - $q;
                    $c[$j] = $sum + (($sum >> 63) & $q);
                    $c[$jl] = ParagonIE_Sodium_Core_MLDSA_Field::mul($z, $diff + (($diff >> 63) & $q));
                }
            }
        }
        for ($j = 0; $j < 256; ++$j) {
            $c[$j] = ParagonIE_Sodium_Core_MLDSA_Field::mul($c[$j], 8347681);
        }
        return new ParagonIE_Sodium_Core_MLDSA_Ring(...$c);
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $rings
     * @return ParagonIE_Sodium_Core_MLDSA_Ntt[]
     */
    public static function nttVec(array $rings): array
    {
        $v = [];
        foreach ($rings as $ring) {
            $v[] = self::ntt($ring);
        }
        return $v;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[] $vectors
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     */
    public static function invNttVec(array $vectors): array
    {
        $r = [];
        foreach ($vectors as $vector) {
            $r[] = self::inverseNtt($vector);
        }
        return $r;
    }

    /**
     *  FIPS 204, Algorithm 46
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $v
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $w
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     */
    public static function addVector(array $v, array $w): array
    {
        $u = [];
        for ($i = 0; $i < count($v); ++$i) {
            $u[$i] = $v[$i]->add($w[$i]);
        }
        return $u;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $v
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $w
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     */
    public static function subVector(array $v, array $w): array
    {
        $u = [];
        for ($i = 0; $i < count($v); ++$i) {
            $u[$i] = $v[$i]->sub($w[$i]);
        }
        return $u;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[] $v
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[] $w
     * @return ParagonIE_Sodium_Core_MLDSA_Ntt[]
     */
    public static function subNttVector(array $v, array $w): array
    {
        $u = [];
        for ($i = 0; $i < count($v); ++$i) {
            $u[$i] = $v[$i]->sub($w[$i]);
        }
        return $u;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $v
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     */
    public static function negateVector(array $v): array
    {
        $u = [];
        for ($i = 0; $i < count($v); ++$i) {
            $u[$i] = $v[$i]->negate();
        }
        return $u;
    }

    /**
     * FIPS 204, Algorithm 47
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt $cHat
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[] $vHat
     * @return ParagonIE_Sodium_Core_MLDSA_Ntt[]
     */
    public static function scalarVectorNtt(ParagonIE_Sodium_Core_MLDSA_Ntt $cHat, array $vHat): array
    {
        $ca = $cHat->toArray();
        $w = [];
        $cnt = count($vHat);
        for ($i = 0; $i < $cnt; ++$i) {
            $va = $vHat[$i]->toArray();
            $r = [];
            for ($n = 0; $n < 256; ++$n) {
                $r[$n] = ParagonIE_Sodium_Core_MLDSA_Field::mul($ca[$n], $va[$n]);
            }
            $w[$i] = new ParagonIE_Sodium_Core_MLDSA_Ntt(...$r);
        }
        return $w;
    }

    /**
     * FIPS 204, Algorithm 48
     *
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[][] $mHat
     * @param ParagonIE_Sodium_Core_MLDSA_Ntt[] $vHat
     * @return ParagonIE_Sodium_Core_MLDSA_Ntt[]
     */
    public static function matrixVectorNtt(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        array $mHat,
        array $vHat
    ): array {
        $wh = [];
        $k = $params->k();
        $l = $params->l();
        $vArrays = [];
        for ($j = 0; $j < $l; ++$j) {
            $vArrays[$j] = $vHat[$j]->toArray();
        }
        for ($i = 0; $i < $k; ++$i) {
            $acc = array_fill(0, 256, 0);
            for ($j = 0; $j < $l; ++$j) {
                $ma = $mHat[$i][$j]->toArray();
                $va = $vArrays[$j];
                for ($n = 0; $n < 256; ++$n) {
                    $acc[$n] = ParagonIE_Sodium_Core_MLDSA_Field::add(
                        $acc[$n],
                        ParagonIE_Sodium_Core_MLDSA_Field::mul($ma[$n], $va[$n])
                    );
                }
            }
            $wh[$i] = new ParagonIE_Sodium_Core_MLDSA_Ntt(...$acc);
        }
        return $wh;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $x
     * @return array{0: ParagonIE_Sodium_Core_MLDSA_Ring[], 1: ParagonIE_Sodium_Core_MLDSA_Ring[]}
     */
    public static function power2roundVec(array $x): array
    {
        $k = count($x);
        $t1 = [];
        $t0 = [];
        for ($i = 0; $i < $k; ++$i) {
            [$t1[$i], $t0[$i]] = $x[$i]->power2Round();
        }
        return [$t1, $t0];
    }

    public static function ringVectorFromSymmetric(array $symmetric): array
    {
        $v = [];
        $len = count($symmetric);
        for ($i = 0; $i < $len; ++$i) {
            $v[$i] = ParagonIE_Sodium_Core_MLDSA_Ring::fromSymmetric($symmetric[$i]);
        }
        return $v;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $vector
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     * @throws SodiumException
     */
    public static function highBitsVec(ParagonIE_Sodium_Core_MLDSA_Params $params, array $vector): array
    {
        $r1 = [];
        for ($i = 0; $i < count($vector); ++$i) {
            $r1[$i] = $vector[$i]->highBits($params);
        }
        return $r1;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $vector
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     * @throws SodiumException
     */
    public static function lowBitsVec(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        array $vector
    ): array {
        $r1 = [];
        for ($i = 0; $i < count($vector); ++$i) {
            $r1[$i] = $vector[$i]->lowBits($params);
        }
        return $r1;
    }

    public static function infinityNormVec(array $vector): int
    {
        $norm = 0;
        for ($i = 0; $i < count($vector); ++$i) {
            $next = $vector[$i]->infinityNorm();
            $norm ^= (($norm - $next) >> 31) & ($norm ^ $next);
        }
        return (int) $norm;
    }

    /**
     * @param ParagonIE_Sodium_Core_MLDSA_Params $params
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $z
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $r
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]|null
     *
     * @throws SodiumException
     */
    public static function makeHintVec(
        ParagonIE_Sodium_Core_MLDSA_Params $params,
        array $z,
        array $r
    ): ?array {
        $hints = [];
        $weight = 0;
        $k = $params->k();
        $gamma2 = $params->gamma2();
        for ($i = 0; $i < $k; ++$i) {
            $za = $z[$i]->toArray();
            $ra = $r[$i]->toArray();
            $ha = [];
            for ($j = 0; $j < 256; ++$j) {
                $ha[$j] = ParagonIE_Sodium_Core_MLDSA_Field::makeHint($za[$j], $ra[$j], $gamma2);
                $weight += $ha[$j];
            }
            $hints[$i] = new ParagonIE_Sodium_Core_MLDSA_Ring(...$ha);
        }
        if ($weight > $params->omega()) {
            return null;
        }
        return $hints;
    }

    /**
     * @param int $c
     * @param ParagonIE_Sodium_Core_MLDSA_Ring[] $vector
     * @return ParagonIE_Sodium_Core_MLDSA_Ring[]
     */
    public static function scalarVectorMul(int $c, array $vector): array
    {
        $w = [];
        $len = count($vector);
        for ($i = 0; $i < $len; ++$i) {
            $w[$i] = $vector[$i]->scalarMul($c);
        }
        return $w;
    }

    /**
     * Get M' from M and ctx
     */
    public static function prepareMessage(string $message, string $ctx): string
    {
        if (ParagonIE_Sodium_Core_Util::strlen($ctx) > 255) {
            throw new SodiumException('Context cannot be more than 255 characters');
        }
        return "\x00" . pack('C', strlen($ctx)) . $ctx . $message;
    }
}
