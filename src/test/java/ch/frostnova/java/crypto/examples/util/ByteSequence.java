package ch.frostnova.java.crypto.examples.util;

import ch.frostnova.util.check.Check;

import java.util.Arrays;
import java.util.HexFormat;

/**
 * A sequence of bytes, or rather a wrapper around a byte array
 *
 * @author pwalser
 * @since 23.05.2019
 */
public class ByteSequence {

    private static final HexFormat HEX = HexFormat.ofDelimiter(":").withUpperCase();

    private final byte[] data;

    public ByteSequence(byte[] data) {
        Check.required(data, "data");
        this.data = data;
    }

    @Override
    public String toString() {
        return data.length + " bytes [" + HEX.formatHex(data) + "]";
    }

    public static String toString(byte[] data) {
        return new ByteSequence(data).toString();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ByteSequence that) || getClass() != that.getClass()) return false;
        return Arrays.equals(data, that.data);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(data);
    }
}
