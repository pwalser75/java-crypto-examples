package ch.frostnova.java.crypto.examples;

import ch.frostnova.java.crypto.examples.util.ByteSequence;
import ch.frostnova.java.crypto.examples.util.RandomUtil;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for HMac signatures
 *
 * @author pwalser
 * @since 10.04.2018
 */
public class HMacTest {

    @Test
    public void testSign() throws Exception {

        var key = new byte[16];
        new SecureRandom().nextBytes(key);
        var data = RandomUtil.randomData(1, 10000);

        var signature1 = sign(key, data);
        var signature2 = sign(key, data);

        System.out.println("Key: " + ByteSequence.toString(key));
        System.out.println("Data: " + ByteSequence.toString(data));
        System.out.println("Signature: " + ByteSequence.toString(signature1));

        assertThat(signature2).containsExactly(signature1);
    }

    public static byte[] sign(byte[] key, byte[] data) throws Exception {
        var mac = Mac.getInstance("HmacSHA256");
        var secretKey = new SecretKeySpec(key, mac.getAlgorithm());

        mac.init(secretKey);
        var signature = mac.doFinal(data);
        return signature;
    }
}
