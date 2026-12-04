package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.RandomUtil;
import org.junit.jupiter.api.Test;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.NamedParameterSpec;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for signing/verification using asymmetric cryptography
 *
 * @author pwalser
 * @since 10.04.2018
 */
public class SignatureTest {

    @Test
    public void testSignVerifyRSA() throws Exception {

        var keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(2048);
        var keyPair = keyGen.generateKeyPair();

        var signatureSpec = "SHA256withRSA";

        testSignVerify(keyPair, signatureSpec);
    }

    @Test
    public void testSignVerifyDSA() throws Exception {

        var keyGen = KeyPairGenerator.getInstance("DSA");
        keyGen.initialize(2048);
        var keyPair = keyGen.generateKeyPair();

        var signatureSpec = "SHA256withDSA";

        testSignVerify(keyPair, signatureSpec);
    }

    @Test
    public void testSignVerifyEC() throws Exception {

        var keyGen = KeyPairGenerator.getInstance("EC");
        keyGen.initialize(256);
        var keyPair = keyGen.generateKeyPair();

        var signatureSpec = "SHA256withECDSA";

        testSignVerify(keyPair, signatureSpec);
    }

    @Test
    public void testSignVerifyMLDSA() throws Exception {

        var keyGen = KeyPairGenerator.getInstance("ML-DSA");
        keyGen.initialize(NamedParameterSpec.ML_DSA_65); // Or ML_DSA_44, ML_DSA_87
        var keyPair = keyGen.generateKeyPair();
        var signatureSpec = "ML-DSA";

        testSignVerify(keyPair, signatureSpec);
    }

    private static void testSignVerify(KeyPair keyPair, String signatureSpec) throws Exception {

        var privateKey = keyPair.getPrivate();
        var publicKey = keyPair.getPublic();

        var data = RandomUtil.randomData(1, 10000);
        var signature = CryptoUtil.sign(privateKey, signatureSpec, data);
        var verified = CryptoUtil.verify(publicKey, signatureSpec, data, signature);
        assertThat(verified).isTrue();
    }
}
