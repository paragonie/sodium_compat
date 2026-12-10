<?php
use PHPUnit\Framework\TestCase;
use PHPUnit\Framework\Attributes\CoversClass;

/**
 * Class SecretStreamTest
 */
#[CoversClass(ParagonIE_Sodium_Compat::class)]
class SecretStreamTest extends TestCase
{
    /**
     * @throws Exception
     */
    public function testStateSerialization(): void
    {
        $key = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_keygen();
        $nonce = random_bytes(12);
        $state = new ParagonIE_Sodium_Core_SecretStream_State($key, $nonce);
        $toString = $state->toString();
        $fromString = ParagonIE_Sodium_Core_SecretStream_State::fromString($toString);

        $this->assertSame(
            $state->getNonce(),
            $fromString->getNonce()
        );
        $this->assertSame(
            $state->getCounter(),
            $fromString->getCounter()
        );
        $this->assertSame(
            $state->getKey(),
            $fromString->getKey()
        );
    }

    /**
     * @throws Exception
     */
    public function testSecretStreamMain(): void
    {
        $key = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_keygen();
        list($pushState, $header) = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_init_push($key);
        $pullState = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_init_pull($header, $key);
        $this->assertEquals(bin2hex($pushState), bin2hex($pullState));

        $aad = '';
        for ($i = 0; $i < 20; ++$i) {
            $msg = random_bytes(1024);
            if ($i === 10) {
                $aad = 'test';
            }
            $encrypt = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_push($pushState, $msg, $aad);
            list($decrypt, $tag) = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_pull($pullState, $encrypt, $aad);
            $this->assertEquals(bin2hex($pushState), bin2hex($pullState));
            $this->assertEquals(bin2hex($msg), bin2hex($decrypt));
            $this->assertEquals(0, $tag);
        }
        ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_rekey($pushState);
        ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_rekey($pullState);
        $this->assertEquals(bin2hex($pushState), bin2hex($pullState));
    }

    /**
     * @throws SodiumException
     */
    public function testExplicitRekeyRejectsThePreviousReceiverState(): void
    {
        $key = str_repeat('K', ParagonIE_Sodium_Compat::CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES);
        [$sender, $header] = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_init_push($key);
        $receiver = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_init_pull($header, $key);
        $previousReceiver = $receiver;

        ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_rekey($sender);
        ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_rekey($receiver);
        $ciphertext = ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_push(
            $sender,
            'message after rekey',
            'associated data'
        );

        $this->assertFalse(
            ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_pull(
                $previousReceiver,
                $ciphertext,
                'associated data'
            )
        );
        $this->assertSame(
            ['message after rekey', 0],
            ParagonIE_Sodium_Compat::crypto_secretstream_xchacha20poly1305_pull(
                $receiver,
                $ciphertext,
                'associated data'
            )
        );
    }
}
