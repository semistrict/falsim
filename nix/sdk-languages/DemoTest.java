// Two JUnit tests the extension marks, and the Java SDK's calls, for
// checks.sdk-languages.
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.falsum.sdk.Falsum;
import dev.falsum.sdk.FalsumExtension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

@ExtendWith(FalsumExtension.class)
class DemoTest {
    @Test
    void passes() {
        assertTrue(Falsum.always(true, "java-holds"));
        Falsum.sometimes(false, "java-sometimes");
    }

    @Test
    void fails() {
        for (int i = 0; i < 2; i++) {
            Falsum.always(false, "java-fails", () -> "java said so");
        }
        Falsum.unreachable("java-unreachable", "reached");
        assertTrue(false);
    }
}
