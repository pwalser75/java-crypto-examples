package ch.frostnova.java.crypto.examples;

import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import java.security.Provider.Service;
import java.security.Security;
import java.util.Arrays;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for Java Security
 *
 * @author pwalser
 * @since 10.04.2018
 */
public class JavaSecurityTest {

    @Test
    public void testAvailableProviders() {

        var securityAlgorithms = Arrays.stream(Security.getProviders())
                .flatMap(p -> p.getServices().stream())
                .collect(Collectors.groupingBy(
                        Service::getType,
                        Collectors.mapping(
                                Service::getAlgorithm,
                                Collectors.toSet())));

        securityAlgorithms.keySet().stream().sorted().forEach(type ->
                System.out.println(type + " :\n   " + securityAlgorithms.get(type).stream().sorted().collect(Collectors.joining(", ")))
        );

        assertThat(securityAlgorithms.get("SSLContext")).contains("TLSv1", "TLSv1.1", "TLSv1.2");
        assertThat(securityAlgorithms.get("KeyGenerator")).contains("AES", "Blowfish", "HmacSHA256", "HmacSHA384", "HmacSHA512");
        assertThat(securityAlgorithms.get("KeyPairGenerator")).contains("DSA", "DiffieHellman", "EC", "RSA");
        assertThat(securityAlgorithms.get("MessageDigest")).contains("MD5", "SHA-224", "SHA-256", "SHA-384", "SHA-512");
        assertThat(securityAlgorithms.get("Mac")).contains("HmacMD5", "HmacSHA256", "HmacSHA384", "HmacSHA512");
    }

    @Test
    public void testUnlimitedCryptographyEnabled() throws Exception {

        var rsaMax = Cipher.getMaxAllowedKeyLength("RSA");
        var ecMax = Cipher.getMaxAllowedKeyLength("EC");
        var aesMax = Cipher.getMaxAllowedKeyLength("AES");

        System.out.println("Java RT version: " + System.getProperty("java.runtime.version"));
        System.out.println("Max. RSA key length: " + rsaMax);
        System.out.println("Max. EC key length: " + ecMax);
        System.out.println("Max. AES key length: " + aesMax);

        var fail = "JCE unlimited strength cryptography not enabled";
        assertThat(rsaMax).as(fail).isEqualTo(Integer.MAX_VALUE);
        assertThat(ecMax).as(fail).isEqualTo(Integer.MAX_VALUE);
        assertThat(aesMax).as(fail).isEqualTo(Integer.MAX_VALUE);
    }
}
