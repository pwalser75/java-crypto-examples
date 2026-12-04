package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import org.junit.jupiter.api.Test;

import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.HKDFParameterSpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.NamedParameterSpec;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Hybrid key agreement using ECDH and ML-KEM, combined with HKDF-SHA256
 * and used to protect an AES-GCM encrypted message.
 *
 * @author pwalser
 * @since 04.12.2026
 */
public class HybridKeyAgreementTest {

    private static final String HKDF_INFO = "hybrid-ecdh-mlkem";
    private static final int AES_KEY_BYTES = 32;

    @Test
    public void testHybridEncryption() throws Exception {

        // Classical ECDH key pairs
        var aliceEcdh = generateEcdhKeyPair();
        var bobEcdh = generateEcdhKeyPair();

        // Post-quantum ML-KEM key pair (Bob's)
        var bobKem = generateKemKeyPair();

        // Alice: ECDH with Bob, and ML-KEM encapsulation to Bob
        var aliceEcdhSecret = ecdh(aliceEcdh.getPrivate(), bobEcdh.getPublic());
        var encapsulated = KEM.getInstance("ML-KEM")
                .newEncapsulator(bobKem.getPublic())
                .encapsulate();

        // Bob: ECDH with Alice, and ML-KEM decapsulation
        var bobEcdhSecret = ecdh(bobEcdh.getPrivate(), aliceEcdh.getPublic());
        var decapsulated = KEM.getInstance("ML-KEM")
                .newDecapsulator(bobKem.getPrivate())
                .decapsulate(encapsulated.encapsulation());

        assertThat(bobEcdhSecret).containsExactly(aliceEcdhSecret);
        assertThat(decapsulated.getEncoded()).containsExactly(encapsulated.key().getEncoded());

        // Both sides derive the same AES key from the ECDH and ML-KEM secrets
        var aliceKey = deriveAesKey(aliceEcdhSecret, encapsulated.key(), encapsulated.encapsulation());
        var bobKey = deriveAesKey(bobEcdhSecret, decapsulated, encapsulated.encapsulation());

        assertThat(bobKey.getEncoded()).containsExactly(aliceKey.getEncoded());

        // Alice sends an encrypted message to Bob
        var message = "Nobody expects the Spanish Inquisition!";
        var data = message.getBytes(StandardCharsets.UTF_8);
        var encrypted = CryptoUtil.encryptGcm(aliceKey, data);
        var decrypted = CryptoUtil.decryptGcm(bobKey, encrypted);

        System.out.println("ECDH secret: " + aliceEcdhSecret.length + " bytes");
        System.out.println("ML-KEM secret: " + encapsulated.key().getEncoded().length + " bytes");
        System.out.println("ML-KEM ciphertext: " + encapsulated.encapsulation().length + " bytes");
        System.out.println("AES key: " + aliceKey.getEncoded().length + " bytes");
        System.out.println("Message: " + message);
        System.out.println("Encrypted Data: " + ByteSequence.toString(encrypted));
        System.out.println("Decrypted Message: " + new String(decrypted, StandardCharsets.UTF_8));

        assertThat(decrypted).containsExactly(data);
        assertThat(new String(decrypted, StandardCharsets.UTF_8)).isEqualTo(message);
    }

    private static KeyPair generateEcdhKeyPair() throws GeneralSecurityException {
        var keyGen = KeyPairGenerator.getInstance("EC");
        keyGen.initialize(256);
        return keyGen.generateKeyPair();
    }

    private static KeyPair generateKemKeyPair() throws GeneralSecurityException {
        var keyGen = KeyPairGenerator.getInstance("ML-KEM");
        keyGen.initialize(NamedParameterSpec.ML_KEM_768);
        return keyGen.generateKeyPair();
    }

    private static byte[] ecdh(PrivateKey privateKey, PublicKey publicKey) throws GeneralSecurityException {
        var keyAgreement = KeyAgreement.getInstance("ECDH");
        keyAgreement.init(privateKey);
        keyAgreement.doPhase(publicKey, true);
        return keyAgreement.generateSecret();
    }

    private static SecretKey deriveAesKey(byte[] ecdhSecret, SecretKey kemSecret, byte[] kemCiphertext) throws GeneralSecurityException {
        var hkdfParams = HKDFParameterSpec.ofExtract()
                .addIKM(ecdhSecret)
                .addIKM(kemSecret.getEncoded())
                .addSalt(kemCiphertext)
                .thenExpand(HKDF_INFO.getBytes(StandardCharsets.UTF_8), AES_KEY_BYTES);
        return KDF.getInstance("HKDF-SHA256").deriveKey("AES", hkdfParams);
    }
}
