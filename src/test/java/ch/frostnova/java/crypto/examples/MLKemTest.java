package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Key encapsulation using ML-KEM (post-quantum)
 *
 * @author pwalser
 * @since 04.12.2026
 */
public class MLKemTest {

    @Test
    public void testEncapsulateDecapsulate() throws Exception {

        var keyGen = KeyPairGenerator.getInstance("ML-KEM");
        keyGen.initialize(NamedParameterSpec.ML_KEM_768);
        var keyPair = keyGen.generateKeyPair();

        var sender = KEM.getInstance("ML-KEM");
        var encapsulated = sender.newEncapsulator(keyPair.getPublic()).encapsulate();

        var receiver = KEM.getInstance("ML-KEM");
        var decapsulated = receiver.newDecapsulator(keyPair.getPrivate())
                .decapsulate(encapsulated.encapsulation());

        System.out.println("Encapsulation: " + ByteSequence.toString(encapsulated.encapsulation()));
        System.out.println("Sender secret: " + ByteSequence.toString(encapsulated.key().getEncoded()));
        System.out.println("Receiver secret: " + ByteSequence.toString(decapsulated.getEncoded()));

        assertThat(decapsulated.getAlgorithm()).isEqualTo(encapsulated.key().getAlgorithm());
        assertThat(decapsulated.getEncoded()).containsExactly(encapsulated.key().getEncoded());
    }
}
