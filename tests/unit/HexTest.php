<?php

use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;

#[CoversClass(ParagonIE_Sodium_Compat::class)]
class HexTest extends TestCase
{
    public static function hexProvider(): array
    {
        return [
            ['0', '', '', true],
            ['00', '', "\0", false],
            ['000', '', '', true],
            ['aBcD01', '', "\xab\xcd\x01", false],
            ['aBcD0', '', '', true],
            ['aBcD012', '', '', true],
            ['aBcD0g', '', '', true],
            ['aBgD01', '', '', true],
            ['DEADBEEF', '', "\xde\xad\xbe\xef", false],
            ['DeAdBeeF', '', "\xde\xad\xbe\xef", false],
            ["De\nAdBe\neF", "\n", "\xde\xad\xbe\xef", false],
            ["De\nAdBe eF", "\n", "\xde\xad\xbe\xef", true],
            ["De\nAdBe eF", "\n ", "\xde\xad\xbe\xef", false],
            ["De AdBe eF", " ", "\xde\xad\xbe\xef", false],
        ];
    }

    /**
     * @dataProvider hexProvider
     */
    #[DataProvider("hexProvider")]
    public function testHex2Bin($hex, $ignore, $binary, $fail): void
    {
        $previousFallback = ParagonIE_Sodium_Compat::$disableFallbackForUnitTests;
        ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = true;
        try {
            $decoded = ParagonIE_Sodium_Compat::hex2bin($hex, $ignore);
            $this->assertFalse($fail, 'This should have failed but did not!');
            $this->assertSame($binary, $decoded, 'Binary mismatch');
        } catch (RangeException|SodiumException $ex) {
            $this->assertTrue($fail, 'An unexpected hex2bin failure occurred');
        } finally {
            ParagonIE_Sodium_Compat::$disableFallbackForUnitTests = $previousFallback;
        }
    }
}
