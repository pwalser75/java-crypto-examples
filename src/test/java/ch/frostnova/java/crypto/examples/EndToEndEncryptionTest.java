package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyAgreement;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * End-2-End encryption using AES and key agreement using ECDSA
 *
 * @author pwalser
 * @since 11.04.2018
 */
public class EndToEndEncryptionTest {

    @Test
    public void testEndToEndEncryption() throws Exception {

        var p1 = new Party();
        var p2 = new Party();

        var secret1 = p1.generateSecret(p2.getPublicKey());
        var secret2 = p2.generateSecret(p1.getPublicKey());

        var secretKey1 = new SecretKeySpec(secret1, 0, secret1.length, "AES");
        var secretKey2 = new SecretKeySpec(secret2, 0, secret2.length, "AES");

        var message = "Nobody expects the Spanish Inquisition!";
        var data = message.getBytes(StandardCharsets.UTF_8);

        // Party 1 sends message to Party 2
        var encrypted = CryptoUtil.encrypt(secretKey1, data);

        // Party 2 decrypts message from Party 1
        var decrypted = CryptoUtil.decrypt(secretKey2, encrypted);
        var decryptedMessage = new String(decrypted, StandardCharsets.UTF_8);

        System.out.println("Message: " + message);
        System.out.println("Message Data: " + ByteSequence.toString(data));
        System.out.println("Encrypted Data: " + ByteSequence.toString(encrypted));
        System.out.println("Decrypted Data: " + ByteSequence.toString(decrypted));
        System.out.println("Decrypted Message: " + decryptedMessage);

        assertThat(decrypted).containsExactly(data);
        assertThat(decryptedMessage).isEqualTo(message);
    }

    public static class Party {

        private final KeyPair keyPair;

        public Party() throws GeneralSecurityException {

            var keyGen = KeyPairGenerator.getInstance("EC");
            keyGen.initialize(256);
            keyPair = keyGen.generateKeyPair();
        }

        public PublicKey getPublicKey() {
            return keyPair.getPublic();
        }

        public byte[] generateSecret(PublicKey otherPublicKey) throws GeneralSecurityException {
            var keyAgreement = KeyAgreement.getInstance("ECDH");
            keyAgreement.init(keyPair.getPrivate());
            keyAgreement.doPhase(otherPublicKey, true);
            return keyAgreement.generateSecret();
        }
    }
}
