<?php

abstract class ParagonIE_Sodium_Core_Base64_Common
{
    /**
     * Encode into Base64
     *
     * Base64 character set "[A-Z][a-z][0-9]+/"
     *
     * @param string $src
     * @return string
     * @throws TypeError
     */
    public static function encode(
        #[SensitiveParameter]
        string $src
    ): string {
        return static::doEncode($src);
    }

    /**
     * Encode into Base64, no = padding
     *
     * Base64 character set "[A-Z][a-z][0-9]+/"
     *
     * @param string $src
     * @return string
     * @throws TypeError
     */
    public static function encodeUnpadded(
        #[SensitiveParameter]
        string $src
    ): string {
        return static::doEncode($src, false);
    }

    /**
     * @param string $src
     * @param bool $pad   Include = padding?
     * @return string
     * @throws TypeError
     */
    protected static function doEncode(
        #[SensitiveParameter]
        string $src,
        bool $pad = true
    ): string {
        $dest = '';
        $srcLen = ParagonIE_Sodium_Core_Util::strlen($src);
        $original = static::class === ParagonIE_Sodium_Core_Base64_Original::class;
        $urlSafe = static::class === ParagonIE_Sodium_Core_Base64_UrlSafe::class;
        $firstSymbol = $original ? 0x0f : 0x0d;
        $secondSymbol = $original ? 3 : 49;
        $i = 0;
        if ($original || $urlSafe) {
            $firstMask = $firstSymbol * 0x0101010101010101;
            $secondMask = $secondSymbol * 0x0101010101010101;
            for (; $i + 8 <= $srcLen; $i += 6) {
                // Read eight bytes, but consume only the top six. The next iteration
                // or the original three-byte loop handles the two lookahead bytes.
                /** @var int $w */
                $w = unpack('J', $src, $i)[1];
                $sextets = (($w >> 58) & 63) | (($w >> 44) & 0x3f00)
                    | (($w >> 30) & 0x3f0000) | (($w >> 16) & 0x3f000000)
                    | (($w >> 2) & 0x3f00000000) | (($w << 12) & 0x3f0000000000)
                    | (($w << 26) & 0x3f000000000000) | (($w << 40) & 0x3f00000000000000);
                // Bit 6 prevents borrows across lanes without setting the sign bit.
                $biased = $sextets | 0x4040404040404040;
                $above25 = ($biased - 0x1a1a1a1a1a1a1a1a) & 0x4040404040404040;
                $above51 = ($biased - 0x3434343434343434) & 0x4040404040404040;
                $above61 = ($biased - 0x3e3e3e3e3e3e3e3e) & 0x4040404040404040;
                $above62 = ($biased - 0x3f3f3f3f3f3f3f3f) & 0x4040404040404040;
                // For values >= 52, clear bit 6 and subtract 11 for a total of 75.
                $ascii = ($biased ^ $above51) - (($above51 - ($above51 >> 6)) & 0x0b0b0b0b0b0b0b0b)
                    + 0x0101010101010101 + (($above25 - ($above25 >> 6)) & 0x0606060606060606)
                    - (($above61 - ($above61 >> 6)) & $firstMask) + (($above62 - ($above62 >> 6)) & $secondMask);
                $dest .= pack('P', $ascii);
            }
        }
        for (; $i + 3 <= $srcLen; $i += 3) {
            /** @var array<int, int> $chunk */
            $chunk = unpack('C3', $src, $i);
            $b0 = $chunk[1];
            $b1 = $chunk[2];
            $b2 = $chunk[3];

            if ($original || $urlSafe) {
                // Place each sextet in its own byte lane and compare all four at once.
                $sextets = ($b0 >> 2)
                    | (((($b0 << 4) | ($b1 >> 4)) & 63) << 8)
                    | (((($b1 << 2) | ($b2 >> 6)) & 63) << 16)
                    | (($b2 & 63) << 24);
                // The high bit in each lane prevents subtraction from borrowing across lanes.
                $biased = $sextets | 0x80808080;
                $above25 = ($biased - 0x1a1a1a1a) & 0x80808080;
                $above51 = ($biased - 0x34343434) & 0x80808080;
                $above61 = ($biased - 0x3e3e3e3e) & 0x80808080;
                $above62 = ($biased - 0x3f3f3f3f) & 0x80808080;
                $ascii = $sextets + 0x41414141
                    + (($above25 - ($above25 >> 7)) & 0x06060606)
                    - (($above51 - ($above51 >> 7)) & 0x4b4b4b4b)
                    - (($above61 - ($above61 >> 7)) & ($firstSymbol * 0x01010101))
                    + (($above62 - ($above62 >> 7)) & ($secondSymbol * 0x01010101));
                $dest .= pack('V', $ascii);
            } else {
                $dest .=
                    static::encode6Bits(               $b0 >> 2       ) .
                    static::encode6Bits((($b0 << 4) | ($b1 >> 4)) & 63) .
                    static::encode6Bits((($b1 << 2) | ($b2 >> 6)) & 63) .
                    static::encode6Bits(  $b2                     & 63);
            }
        }
        // The last chunk, which may have padding:
        if ($i < $srcLen) {
            /** @var array<int, int> $chunk */
            $chunk = unpack('C*', ParagonIE_Sodium_Core_Util::substr($src, $i, $srcLen - $i));
            $b0 = $chunk[1];
            if ($i + 1 < $srcLen) {
                $b1 = $chunk[2];
                $dest .=
                    static::encode6Bits($b0 >> 2) .
                    static::encode6Bits((($b0 << 4) | ($b1 >> 4)) & 63) .
                    static::encode6Bits(($b1 << 2) & 63);
                if ($pad) {
                    $dest .= '=';
                }
            } else {
                $dest .=
                    static::encode6Bits( $b0 >> 2) .
                    static::encode6Bits(($b0 << 4) & 63);
                if ($pad) {
                    $dest .= '==';
                }
            }
        }
        return $dest;
    }

    /**
     * Decode from base64 into binary
     *
     * @throws RangeException
     * @throws TypeError
     */
    public static function decode(
        #[SensitiveParameter]
        string $src,
        bool $strictPadding = false
    ): string {
        // Remove padding
        $srcLen = ParagonIE_Sodium_Core_Util::strlen($src);
        if ($srcLen === 0) {
            return '';
        }

        if ($strictPadding) {
            if (($srcLen & 3) !== 0) {
                throw new RangeException('Incorrect padding');
            }
            if ($src[$srcLen - 1] === '=') {
                $srcLen--;
                if ($src[$srcLen - 1] === '=') {
                    $srcLen--;
                }
            }
            if (($srcLen & 3) === 1) {
                throw new RangeException(
                    'Incorrect padding'
                );
            }
            if ($src[$srcLen - 1] === '=') {
                throw new RangeException(
                    'Incorrect padding'
                );
            }
        } else {
            $src = rtrim($src, '=');
            $srcLen =  ParagonIE_Sodium_Core_Util::strlen($src);
        }

        $err = 0;
        $dest = '';
        $original = static::class === ParagonIE_Sodium_Core_Base64_Original::class;
        $packed = PHP_INT_SIZE >= 8
            && ($original || static::class === ParagonIE_Sodium_Core_Base64_UrlSafe::class);
        $symbol62 = $original ? 0x2b2b2b2b : 0x2d2d2d2d;
        $symbol63 = $original ? 0x2f2f2f2f : 0x5f5f5f5f;
        // Main loop (no padding):
        for ($i = 0; $i + 4 <= $srcLen; $i += 4) {
            if ($packed) {
                /** @var int $word */
                $word = unpack('V', $src, $i)[1];
                // Set each high bit so the range checks cannot borrow across bytes.
                $biased = $word | 0x80808080;
                $upper = (($biased - 0x41414141) ^ ($biased - 0x5b5b5b5b)) & 0x80808080;
                $lower = (($biased - 0x61616161) ^ ($biased - 0x7b7b7b7b)) & 0x80808080;
                $digit = (($biased - 0x30303030) ^ ($biased - 0x3a3a3a3a)) & 0x80808080;
                $extra62 = (($biased - $symbol62) ^ ($biased - $symbol62 - 0x01010101)) & 0x80808080;
                $extra63 = (($biased - $symbol63) ^ ($biased - $symbol63 - 0x01010101)) & 0x80808080;
                $err |= (($upper | $lower | $digit | $extra62 | $extra63) ^ 0x80808080) | ($word & 0x80808080);
                // Expand each matching high bit into a seven-bit mask.
                $sextets = (
                    (($upper - ($upper >> 7)) & ($biased - 0x41414141))
                    | (($lower - ($lower >> 7)) & ($biased - 0x47474747))
                    | (($digit - ($digit >> 7)) & ($biased + 0x04040404))
                    | (($extra62 - ($extra62 >> 7)) & 0x3e3e3e3e)
                    | (($extra63 - ($extra63 >> 7)) & 0x3f3f3f3f)
                ) & 0x3f3f3f3f;
                $dest .= pack(
                    'vC',
                    (($sextets & 63) << 2) | (($sextets >> 12) & 3)
                        | (($sextets << 4) & 0xf000) | (($sextets >> 10) & 0x0f00),
                    (($sextets >> 10) & 0xc0) | ($sextets >> 24)
                );
            } else {
                /** @var array<int, int> $chunk */
                $chunk = unpack('C*', ParagonIE_Sodium_Core_Util::substr($src, $i, 4));
                $c0 = static::decode6Bits($chunk[1]);
                $c1 = static::decode6Bits($chunk[2]);
                $c2 = static::decode6Bits($chunk[3]);
                $c3 = static::decode6Bits($chunk[4]);

                $dest .= pack(
                    'CCC',
                    ((($c0 << 2) | ($c1 >> 4)) & 0xff),
                    ((($c1 << 4) | ($c2 >> 2)) & 0xff),
                    ((($c2 << 6) | $c3) & 0xff)
                );
                $err |= ($c0 | $c1 | $c2 | $c3) >> 8;
            }
        }
        // The last chunk, which may have padding:
        if ($i < $srcLen) {
            /** @var array<int, int> $chunk */
            $chunk = unpack('C*', ParagonIE_Sodium_Core_Util::substr($src, $i, $srcLen - $i));
            $c0 = static::decode6Bits($chunk[1]);

            if ($i + 2 < $srcLen) {
                $c1 = static::decode6Bits($chunk[2]);
                $c2 = static::decode6Bits($chunk[3]);
                $dest .= pack(
                    'CC',
                    ((($c0 << 2) | ($c1 >> 4)) & 0xff),
                    ((($c1 << 4) | ($c2 >> 2)) & 0xff)
                );
                $err |= ($c0 | $c1 | $c2) >> 8;
                $err |= ($c2 & 0x03);
            } elseif ($i + 1 < $srcLen) {
                $c1 = static::decode6Bits($chunk[2]);
                $dest .= pack(
                    'C',
                    ((($c0 << 2) | ($c1 >> 4)) & 0xff)
                );
                $err |= ($c0 | $c1) >> 8;
                $err |= ($c1 & 0x0f);
            }
        }
        $check = ($err === 0);
        if (!$check) {
            throw new RangeException(
                'Base64::decode() only expects characters in the correct base64 alphabet'
            );
        }
        return $dest;
    }

    public static function decodeNoPadding(
        #[SensitiveParameter]
        string $encodedString
    ): string {
        $srcLen = strlen($encodedString);
        if ($srcLen === 0) {
            return '';
        }
        if (($srcLen & 3) === 1) {
            throw new RangeException('Incorrect padding');
        }
        if (str_contains($encodedString, '=')) {
            throw new InvalidArgumentException(
                "decodeNoPadding() doesn't tolerate padding"
            );
        }
        return static::decode($encodedString);
    }

    abstract protected static function decode6Bits(
        #[SensitiveParameter]
        int $src
    ): int;

    abstract protected static function encode6Bits(
        #[SensitiveParameter]
        int $src
    ): string;
}
