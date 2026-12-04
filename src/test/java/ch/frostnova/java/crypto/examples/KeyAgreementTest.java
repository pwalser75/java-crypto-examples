package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import org.junit.jupiter.api.Test;

import javax.crypto.KeyAgreement;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Key agreement using ECDSA
 *
 * @author pwalser
 * @since 11.04.2018
 */
public class KeyAgreementTest {

    @Test
    public void testKeyAgreement() throws Exception {

        var p1 = new Party();
        var p2 = new Party();

        var secret1 = p1.generateSecret(p2.getPublicKey());
        var secret2 = p2.generateSecret(p1.getPublicKey());

        System.out.println("Secret 1: " + ByteSequence.toString(secret1));
        System.out.println("Secret 2: " + ByteSequence.toString(secret2));
        assertThat(secret2).containsExactly(secret1);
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
