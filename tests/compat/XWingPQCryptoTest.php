<?php

use PHPUnit\Framework\Attributes\Before;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;

/**
 * @requires extension pqcrypto
 */
#[CoversClass(ParagonIE_Sodium_Compat::class)]
#[RequiresPhpExtension('pqcrypto')]
class XWingPQCryptoTest extends XWingCompatTest
{
    /**
     * @before
     */
    #[Before]
    public function before(): void
    {
        parent::before();
        ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = false;
    }

    public static function lowOrderPoints(): array
    {
        return parent::lowOrderPoints() + [
            'order 8' => [hex2bin('e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800')],
            'other order 8' => [hex2bin('5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157')],
            'p-1' => [hex2bin('ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')],
            'p' => [hex2bin('edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')],
            'p+1' => [hex2bin('eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')],
            'zero with the high bit set' => [str_repeat("\0", 31) . "\x80"]
        ];
    }

    /**
     * @dataProvider lowOrderPoints
     */
    #[DataProvider('lowOrderPoints')]
    public function testRandomizedEncapsulationRejectsLowOrderPublicKey(string $point): void
    {
        $pair = ParagonIE_Sodium_Compat::crypto_kem_xwing_seed_keypair(str_repeat("\x23", 32));
        $public = ParagonIE_Sodium_Compat::crypto_kem_xwing_publickey($pair);
        $this->expectException(SodiumException::class);
        ParagonIE_Sodium_Compat::crypto_kem_xwing_enc(substr($public, 0, 1184) . $point);
    }

    public function testRejectsUnreducedPublicKey(): void
    {
        $pair = ParagonIE_Sodium_Compat::crypto_kem_xwing_seed_keypair(str_repeat("\x23", 32));
        $public = ParagonIE_Sodium_Compat::crypto_kem_xwing_publickey($pair);
        $this->expectException(SodiumException::class);
        ParagonIE_Sodium_Compat::crypto_kem_xwing_enc("\xff\xff" . substr($public, 2));
    }

    /**
     * @throws SodiumException
     */
    public function testSeedKeypairMatchesPHPImplementation(): void
    {
        $seed = random_bytes(32);
        $this->assertSame(
            ParagonIE_Sodium_Core_XWing::seedKeypair($seed),
            ParagonIE_Sodium_Compat::crypto_kem_xwing_seed_keypair($seed)
        );
    }

    /**
     * @throws SodiumException
     */
    public function testPHPDecapsulatesExtensionCiphertext(): void
    {
        $keypair = ParagonIE_Sodium_Compat::crypto_kem_xwing_keypair();
        $secret = ParagonIE_Sodium_Compat::crypto_kem_xwing_secretkey($keypair);
        $this->assertSame(ParagonIE_Sodium_Core_XWing::seedKeypair($secret), $keypair);
        $result = ParagonIE_Sodium_Compat::crypto_kem_xwing_enc(
            ParagonIE_Sodium_Compat::crypto_kem_xwing_publickey($keypair)
        );
        $this->assertSame($result[1], ParagonIE_Sodium_Core_XWing::dec($result[0], $secret));
    }

    /**
     * @throws SodiumException
     */
    public function testExtensionDecapsulatesPHPCiphertext(): void
    {
        $keypair = ParagonIE_Sodium_Core_XWing::seedKeypair(random_bytes(32));
        $result = ParagonIE_Sodium_Core_XWing::enc(substr($keypair, 32), random_bytes(64));
        $this->assertSame(
            $result[1],
            ParagonIE_Sodium_Compat::crypto_kem_xwing_dec($result[0], substr($keypair, 0, 32))
        );
    }
}
