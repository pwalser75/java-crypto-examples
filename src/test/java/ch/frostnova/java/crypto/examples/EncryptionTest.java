package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import ch.frostnova.java.crypto.examples.util.RandomUtil;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyGenerator;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for symmetric cryptography
 *
 * @author pwalser
 * @since 10.04.2018
 */
public class EncryptionTest {

    @Test
    public void testEncryptText() throws Exception {

        var message = "Nobody expects the Spanish Inquisition!";
        var data = message.getBytes(StandardCharsets.UTF_8);

        var keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        var secretKey = keyGen.generateKey();

        var encrypted = CryptoUtil.encrypt(secretKey, data);
        var decrypted = CryptoUtil.decrypt(secretKey, encrypted);
        var decryptedMessage = new String(decrypted, StandardCharsets.UTF_8);

        System.out.println("Message: " + message);
        System.out.println("Message Data: " + ByteSequence.toString(data));
        System.out.println("Encrypted Data: " + ByteSequence.toString(encrypted));
        System.out.println("Decrypted Data: " + ByteSequence.toString(decrypted));
        System.out.println("Decrypted Message: " + decryptedMessage);

        assertThat(decrypted).containsExactly(data);
        assertThat(decryptedMessage).isEqualTo(message);
    }

    @Test
    public void testEncryptRandomData() throws Exception {

        var data = RandomUtil.randomData(1, 10000);

        var keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        var secretKey = keyGen.generateKey();

        var encrypted = CryptoUtil.encrypt(secretKey, data);
        var decrypted = CryptoUtil.decrypt(secretKey, encrypted);

        assertThat(decrypted).containsExactly(data);
    }
}
