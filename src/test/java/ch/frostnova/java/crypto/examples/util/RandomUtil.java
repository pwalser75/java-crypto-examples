package ch.frostnova.java.crypto.examples.util;

import ch.frostnova.util.check.Check;
import ch.frostnova.util.check.CheckNumber;

import java.util.concurrent.ThreadLocalRandom;

/**
 * Random utility functions.
 *
 * @author pwalser
 * @since 10.04.2018
 */
public final class RandomUtil {

    private RandomUtil() {

    }

    public static byte[] randomData(int min, int max) {
        Check.required(min, "min", CheckNumber.min(1));
        Check.required(max, "max", CheckNumber.min(min));

        var random = ThreadLocalRandom.current();
        var data = new byte[min + random.nextInt(max - min + 1)];
        random.nextBytes(data);
        return data;
    }
}
