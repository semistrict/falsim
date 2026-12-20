// SPDX-License-Identifier: MIT
package dev.falsum.sdk;

import java.util.Optional;
import org.junit.jupiter.api.extension.BeforeTestExecutionCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.TestWatcher;

/**
 * A JUnit 5 extension that marks each test's start and result for Falsum,
 * named {@code Class.method}:
 *
 * <pre>
 * &#64;ExtendWith(FalsumExtension.class)
 * class InventoryTest { ... }
 * </pre>
 */
public final class FalsumExtension implements BeforeTestExecutionCallback, TestWatcher {
    private static String name(ExtensionContext context) {
        return context.getRequiredTestClass().getSimpleName() + "." + context.getRequiredTestMethod().getName();
    }

    @Override
    public void beforeTestExecution(ExtensionContext context) {
        Falsum.testBegin(name(context));
    }

    @Override
    public void testSuccessful(ExtensionContext context) {
        Falsum.testEnd(name(context), Falsum.Result.PASS);
    }

    @Override
    public void testFailed(ExtensionContext context, Throwable cause) {
        Falsum.testEnd(name(context), Falsum.Result.FAIL);
    }

    @Override
    public void testAborted(ExtensionContext context, Throwable cause) {
        Falsum.testEnd(name(context), Falsum.Result.SKIP);
    }

    @Override
    public void testDisabled(ExtensionContext context, Optional<String> reason) {
        Falsum.testEnd(name(context), Falsum.Result.SKIP);
    }
}
