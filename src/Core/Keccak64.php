<?php

if (class_exists('ParagonIE_Sodium_Core_Keccak64', false)) {
    return;
}

/**
 * @internal
 * @psalm-suppress ClassMustBeFinal Extended by the platform-selected Keccak facade.
 */
class ParagonIE_Sodium_Core_Keccak64 extends ParagonIE_Sodium_Core_Util
{
    const ROUNDS = 24;
    /** @var int[] */
    public static $RC = array(
        1,
        32898,
        -9223372036854742902,
        -9223372034707259392,
        32907,
        2147483649,
        -9223372034707259263,
        -9223372036854743031,
        138,
        136,
        2147516425,
        2147483658,
        2147516555,
        -9223372036854775669,
        -9223372036854742903,
        -9223372036854743037,
        -9223372036854743038,
        -9223372036854775680,
        32778,
        -9223372034707292150,
        -9223372034707259263,
        -9223372036854742912,
        2147483649,
        -9223372034707259384
    );
    /** @var int[] */
    private $state;
    /** @var string */
    private $buffer = '';
    /** @var int */
    private $rate;
    /** @var int */
    private $suffix;
    /** @var bool */
    private $squeezing = false;
    /** @var bool */
    private $hasOutputBlock = false;
    /** @var string */
    private $squeezeBuffer = '';

    /**
     * @param int $rate
     * @param int $suffix
     */
    private function __construct($rate, $suffix = 0x1f)
    {
        $this->rate = $rate;
        $this->suffix = $suffix;
        $this->state = array(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
    }

    /**
     * SHAKE128: rate=168, capacity=256
     *
     * @return ParagonIE_Sodium_Core_Keccak64
     * @psalm-suppress PossiblyUnusedMethod Selected by the 64-bit Keccak facade.
     */
    public static function shake128()
    {
        return new self(168, 0x1f);
    }

    /**
     * SHAKE256: rate=136, capacity=512
     *
     * @return ParagonIE_Sodium_Core_Keccak64
     * @psalm-suppress PossiblyUnusedMethod Selected by the 64-bit Keccak facade.
     */
    public static function shake256()
    {
        return new self(136, 0x1f);
    }

    /**
     * @param string $message
     * @return string
     * @psalm-suppress PossiblyUnusedMethod Selected by the 64-bit Keccak facade.
     */
    public static function sha3_256($message)
    {
        $state = new self(136, 0x6);
        return $state->absorb($message)->squeeze(32);
    }

    /**
     * @param string $message
     * @return string
     * @psalm-suppress PossiblyUnusedMethod Selected by the 64-bit Keccak facade.
     */
    public static function sha3_512($message)
    {
        $state = new self(72, 0x6);
        return $state->absorb($message)->squeeze(64);
    }

    /**
     * @param string $data
     * @return ParagonIE_Sodium_Core_Keccak64
     */
    public function absorb($data)
    {
        if ($this->squeezing) {
            throw new SodiumException("Cannot absorb after squeezing");
        }
        $length = ParagonIE_Sodium_Core_Util::strlen($data);
        $offset = 0;
        if ($this->buffer !== '') {
            $take = min($this->rate - ParagonIE_Sodium_Core_Util::strlen($this->buffer), $length);
            $this->buffer .= ParagonIE_Sodium_Core_Util::substr($data, 0, $take);
            if (ParagonIE_Sodium_Core_Util::strlen($this->buffer) < $this->rate) {
                return $this;
            }
            $this->absorbBlock($this->buffer);
            $this->buffer = '';
            $offset = $take;
        }
        // Copy each rate block once, rather than the entire remaining input.
        while ($length - $offset >= $this->rate) {
            $this->absorbBlock(ParagonIE_Sodium_Core_Util::substr($data, $offset, $this->rate));
            $offset += $this->rate;
        }
        $this->buffer = ParagonIE_Sodium_Core_Util::substr($data, $offset);
        return $this;
    }

    /**
     * @param int $length
     * @return string
     */
    public function squeeze($length)
    {
        if ($length < 0) {
            throw new SodiumException("Negative output length");
        }
        if (!$this->squeezing) {
            $this->finalize();
        }
        $output = '';
        if ($this->squeezeBuffer !== '') {
            $take = min($length, ParagonIE_Sodium_Core_Util::strlen($this->squeezeBuffer));
            $output .= ParagonIE_Sodium_Core_Util::substr($this->squeezeBuffer, 0, $take);
            $this->squeezeBuffer = ParagonIE_Sodium_Core_Util::substr($this->squeezeBuffer, $take);
            $length -= $take;
        }
        while ($length > 0) {
            $block = $this->squeezeBlock();
            $take = min($length, $this->rate);
            $output .= ParagonIE_Sodium_Core_Util::substr($block, 0, $take);
            if ($take < $this->rate) {
                $this->squeezeBuffer = ParagonIE_Sodium_Core_Util::substr($block, $take);
            }
            $length -= $take;
        }
        return $output;
    }

    /**
     * @return void
     */
    private function finalize()
    {
        $padLen = ParagonIE_Sodium_Core_Util::strlen($this->buffer);
        $pad = str_pad($this->buffer, $this->rate, "\x00");
        $pad[$padLen] = self::intToChr(self::chrToInt($pad[$padLen]) | $this->suffix);
        $last = $this->rate - 1;
        $pad[$last] = self::intToChr(self::chrToInt($pad[$last]) | 0x80);
        $this->absorbBlock($pad);
        $this->squeezing = true;
        $this->buffer = '';
    }

    /**
     * @param string $block
     * @return void
     */
    private function absorbBlock($block)
    {
        $words = $this->rate >> 3;
        for ($i = 0; $i < $words; $i++) {
            /** @var array{1: int, 2: int} $words64 */
            $words64 = unpack('V2', ParagonIE_Sodium_Core_Util::substr($block, $i << 3, 8));
            $this->state[$i] ^= $words64[1] | ($words64[2] << 32);
        }
        $this->permute();
    }

    /**
     * @return string
     */
    private function squeezeBlock()
    {
        if ($this->hasOutputBlock) {
            $this->permute();
        }
        $this->hasOutputBlock = true;
        // Pack the complete output block once, using the portable little-endian word format.
        $words = array('V*');
        $count = $this->rate >> 3;
        for ($i = 0; $i < $count; ++$i) {
            $words[] = $this->state[$i] & 0xffffffff;
            $words[] = ($this->state[$i] >> 32) & 0xffffffff;
        }
        return call_user_func_array('pack', $words);
    }

    /**
     * @return void
     */
    private function permute()
    {
        list(
            $s0, $s1, $s2, $s3, $s4,
            $s5, $s6, $s7, $s8, $s9,
            $s10, $s11, $s12, $s13, $s14,
            $s15, $s16, $s17, $s18, $s19,
            $s20, $s21, $s22, $s23, $s24
        ) = $this->state;
        for ($round = 0; $round < self::ROUNDS; $round++) {
            // θ — inline rotl64($c, 1) to avoid 5 calls/round
            $c0 = $s0 ^ $s5 ^ $s10 ^ $s15 ^ $s20;
            $c1 = $s1 ^ $s6 ^ $s11 ^ $s16 ^ $s21;
            $c2 = $s2 ^ $s7 ^ $s12 ^ $s17 ^ $s22;
            $c3 = $s3 ^ $s8 ^ $s13 ^ $s18 ^ $s23;
            $c4 = $s4 ^ $s9 ^ $s14 ^ $s19 ^ $s24;
            $d0 = $c4 ^ ($c1 << 1 | $c1 >> 63 & 1);
            $d1 = $c0 ^ ($c2 << 1 | $c2 >> 63 & 1);
            $d2 = $c1 ^ ($c3 << 1 | $c3 >> 63 & 1);
            $d3 = $c2 ^ ($c4 << 1 | $c4 >> 63 & 1);
            $d4 = $c3 ^ ($c0 << 1 | $c0 >> 63 & 1);
            $s0 ^= $d0;
            $s1 ^= $d1;
            $s2 ^= $d2;
            $s3 ^= $d3;
            $s4 ^= $d4;
            $s5 ^= $d0;
            $s6 ^= $d1;
            $s7 ^= $d2;
            $s8 ^= $d3;
            $s9 ^= $d4;
            $s10 ^= $d0;
            $s11 ^= $d1;
            $s12 ^= $d2;
            $s13 ^= $d3;
            $s14 ^= $d4;
            $s15 ^= $d0;
            $s16 ^= $d1;
            $s17 ^= $d2;
            $s18 ^= $d3;
            $s19 ^= $d4;
            $s20 ^= $d0;
            $s21 ^= $d1;
            $s22 ^= $d2;
            $s23 ^= $d3;
            $s24 ^= $d4;
            // ρ and π — rotate into the destination lanes.
            $r0 = $s0;
            $r10 = ($s1 << 1) | (($s1 >> 63) & 0x1);
            $r7 = ($s10 << 3) | (($s10 >> 61) & 0x7);
            $r11 = ($s7 << 6) | (($s7 >> 58) & 0x3f);
            $r17 = ($s11 << 10) | (($s11 >> 54) & 0x3ff);
            $r18 = ($s17 << 15) | (($s17 >> 49) & 0x7fff);
            $r3 = ($s18 << 21) | (($s18 >> 43) & 0x1fffff);
            $r5 = ($s3 << 28) | (($s3 >> 36) & 0xfffffff);
            $r16 = ($s5 << 36) | (($s5 >> 28) & 0xfffffffff);
            $r8 = ($s16 << 45) | (($s16 >> 19) & 0x1fffffffffff);
            $r21 = ($s8 << 55) | (($s8 >> 9) & 0x7fffffffffffff);
            $r24 = ($s21 << 2) | (($s21 >> 62) & 0x3);
            $r4 = ($s24 << 14) | (($s24 >> 50) & 0x3fff);
            $r15 = ($s4 << 27) | (($s4 >> 37) & 0x7ffffff);
            $r23 = ($s15 << 41) | (($s15 >> 23) & 0x1ffffffffff);
            $r19 = ($s23 << 56) | (($s23 >> 8) & 0xffffffffffffff);
            $r13 = ($s19 << 8) | (($s19 >> 56) & 0xff);
            $r12 = ($s13 << 25) | (($s13 >> 39) & 0x1ffffff);
            $r2 = ($s12 << 43) | (($s12 >> 21) & 0x7ffffffffff);
            $r20 = ($s2 << 62) | (($s2 >> 2) & 0x3fffffffffffffff);
            $r14 = ($s20 << 18) | (($s20 >> 46) & 0x3ffff);
            $r22 = ($s14 << 39) | (($s14 >> 25) & 0x7fffffffff);
            $r9 = ($s22 << 61) | (($s22 >> 3) & 0x1fffffffffffffff);
            $r6 = ($s9 << 20) | (($s9 >> 44) & 0xfffff);
            $r1 = ($s6 << 44) | (($s6 >> 20) & 0xfffffffffff);

            // χ — read each row from the rotated lanes.
            $s0 = $r0 ^ ((~$r1) & $r2);
            $s1 = $r1 ^ ((~$r2) & $r3);
            $s2 = $r2 ^ ((~$r3) & $r4);
            $s3 = $r3 ^ ((~$r4) & $r0);
            $s4 = $r4 ^ ((~$r0) & $r1);

            $s5 = $r5 ^ ((~$r6) & $r7);
            $s6 = $r6 ^ ((~$r7) & $r8);
            $s7 = $r7 ^ ((~$r8) & $r9);
            $s8 = $r8 ^ ((~$r9) & $r5);
            $s9 = $r9 ^ ((~$r5) & $r6);

            $s10 = $r10 ^ ((~$r11) & $r12);
            $s11 = $r11 ^ ((~$r12) & $r13);
            $s12 = $r12 ^ ((~$r13) & $r14);
            $s13 = $r13 ^ ((~$r14) & $r10);
            $s14 = $r14 ^ ((~$r10) & $r11);

            $s15 = $r15 ^ ((~$r16) & $r17);
            $s16 = $r16 ^ ((~$r17) & $r18);
            $s17 = $r17 ^ ((~$r18) & $r19);
            $s18 = $r18 ^ ((~$r19) & $r15);
            $s19 = $r19 ^ ((~$r15) & $r16);

            $s20 = $r20 ^ ((~$r21) & $r22);
            $s21 = $r21 ^ ((~$r22) & $r23);
            $s22 = $r22 ^ ((~$r23) & $r24);
            $s23 = $r23 ^ ((~$r24) & $r20);
            $s24 = $r24 ^ ((~$r20) & $r21);

            // ι
            $s0 ^= self::$RC[$round];
        }
        $this->state = array(
            $s0, $s1, $s2, $s3, $s4,
            $s5, $s6, $s7, $s8, $s9,
            $s10, $s11, $s12, $s13, $s14,
            $s15, $s16, $s17, $s18, $s19,
            $s20, $s21, $s22, $s23, $s24
        );
    }
}
