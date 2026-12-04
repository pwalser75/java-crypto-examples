package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import ch.frostnova.java.crypto.examples.util.RandomUtil;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for symmetric cryptography with passwords (PBE)
 *
 * @author pwalser
 * @since 10.04.2018
 */
public class PasswordBasedEncryptionTest {

    @Test
    public void testEncryptText() throws Exception {

        var password = "$3crEt-0O7";
        var salt = new byte[16];
        new SecureRandom().nextBytes(salt);

        var message = "Nobody expects the Spanish Inquisition!";

        var data = message.getBytes(StandardCharsets.UTF_8);
        var iterations = 10000;
        var encrypted = CryptoUtil.encrypt(password, salt, iterations, data);
        var decrypted = CryptoUtil.decrypt(password, salt, iterations, encrypted);
        var decryptedMessage = new String(decrypted, StandardCharsets.UTF_8);

        System.out.println("Message: " + message);
        System.out.println("Password: " + password);
        System.out.println("Salt: " + ByteSequence.toString(salt));
        System.out.println("Message Data: " + ByteSequence.toString(data));
        System.out.println("Encrypted Data: " + ByteSequence.toString(encrypted));
        System.out.println("Decrypted Data: " + ByteSequence.toString(decrypted));
        System.out.println("Decrypted Message: " + decryptedMessage);
        assertThat(decrypted).containsExactly(data);
    }

    @Test
    public void testEncryptRandomData() throws Exception {

        var password = "$3crEt-0O7";
        var salt = new byte[16];
        new SecureRandom().nextBytes(salt);

        var data = RandomUtil.randomData(1, 10000);

        var iterations = 10000;
        var encrypted = CryptoUtil.encrypt(password, salt, iterations, data);
        var decrypted = CryptoUtil.decrypt(password, salt, iterations, encrypted);
        assertThat(decrypted).containsExactly(data);
    }
}
