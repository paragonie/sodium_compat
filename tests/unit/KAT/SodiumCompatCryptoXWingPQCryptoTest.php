<?php

use PHPUnit\Framework\Attributes\Before;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\RequiresPhpExtension;

/**
 * @requires extension pqcrypto
 */
#[CoversClass(ParagonIE_Sodium_Compat::class)]
#[RequiresPhpExtension('pqcrypto')]
class SodiumCompatCryptoXWingPQCryptoTest extends SodiumCompatCryptoXWingTest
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
}
