// Two JUnit tests the extension marks, and the Java SDK's calls, for
// checks.sdk-languages.
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.falsim.sdk.Falsim;
import dev.falsim.sdk.FalsimExtension;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

@ExtendWith(FalsimExtension.class)
class DemoTest {
    @Test
    void passes() {
        assertTrue(Falsim.always(true, "java-holds"));
        Falsim.sometimes(false, "java-sometimes");
    }

    @Test
    void fails() {
        for (int i = 0; i < 2; i++) {
            Falsim.always(false, "java-fails", () -> "java said so");
        }
        Falsim.unreachable("java-unreachable", "reached");
        assertTrue(false);
    }
}
