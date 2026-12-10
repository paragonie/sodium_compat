<?php

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;

#[CoversClass(ParagonIE_Sodium_Compat::class)]
class SodiumCompatCryptoGenericHashTest extends KnownAnswerTestCase
{
    /**
     * @return array<int, array<int, string>>
     */
    public static function successfulTestCases(): array
    {
        return [
            [
                str_repeat('41', 16),
                'This is a test message.',
                '32da03d00d6a59c9428daf966789e7fe71c3792c2da23b059f3ea24b2892617c',
            ],
            [
                str_repeat('41', 32),
                'This is a test message.',
                '3477097b1111a9f866efc655ac158c95275da2064ce48599483a2f893c73a8d5',
            ],
            [
                str_repeat('41', 64),
                'This is a test message.',
                '04432dd3b97ec7e2197f19fe1936fb047998ee45a2fb589b1cf20bb605412a38',
            ],
            [
                str_repeat("ff", 16),
                'This is a test message.',
                '75f8095e09b5f8a7c4afe80dc4c64034a0a93a06628bad51c6e5df200b0ef92e',
            ],
            [
                '48124192471298471298471298479124', // key
                'This is a test message.', // message
                '4b10645c7f1a21f4532748e29e4e6fb748f5dee0a3e2284ddc0b90ffcd63b938', // hash
            ],
        ];
    }

    /**
     * @dataProvider successfulTestCases
     */
    #[DataProvider('successfulTestCases')]
    public function testGenericHash(string $key, string $message, string $hash): void
    {
        $k = $this->hextobin($key);
        $m = $message;

        $calculatedHash = ParagonIE_Sodium_Compat::crypto_generichash($m, $k, 32);
        $this->assertSame(
            $hash,
            ParagonIE_Sodium_Compat::bin2hex($calculatedHash)
        );
    }

    /**
     * @dataProvider successfulTestCases
     */
    #[DataProvider('successfulTestCases')]
    public function testGenericHashStreaming(string $key, string $message, string $hash): void
    {
        $k = $this->hextobin($key);
        $m1 = substr($message, 0, 10);
        $m2 = substr($message, 10);

        $state = ParagonIE_Sodium_Compat::crypto_generichash_init($k, 32);
        ParagonIE_Sodium_Compat::crypto_generichash_update($state, $m1);
        ParagonIE_Sodium_Compat::crypto_generichash_update($state, $m2);
        $calculatedHash = ParagonIE_Sodium_Compat::crypto_generichash_final($state, 32);

        $this->assertSame(
            $hash,
            ParagonIE_Sodium_Compat::bin2hex($calculatedHash)
        );
    }

    public function testInvalidKeyLengths(): void
    {
        $this->expectException(SodiumException::class);
        $this->expectExceptionMessage('Unsupported key size. Must be at least CRYPTO_GENERICHASH_KEYBYTES_MIN bytes long.');
        ParagonIE_Sodium_Compat::crypto_generichash(
            'message',
            str_repeat("\x00", 15)
        );
    }

    public function testInvalidKeyLengthsMax(): void
    {
        $this->expectException(SodiumException::class);
        $this->expectExceptionMessage('Unsupported key size. Must be at most CRYPTO_GENERICHASH_KEYBYTES_MAX bytes long.');
        ParagonIE_Sodium_Compat::crypto_generichash(
            'message',
            str_repeat("\x00", 65)
        );
    }
}
