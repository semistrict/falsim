// SPDX-License-Identifier: MIT
package dev.falsim.sdk;

import java.util.Optional;
import org.junit.jupiter.api.extension.BeforeTestExecutionCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.junit.jupiter.api.extension.TestWatcher;

/**
 * A JUnit 5 extension that marks each test's start and result for Falsim,
 * named {@code Class.method}:
 *
 * <pre>
 * &#64;ExtendWith(FalsimExtension.class)
 * class InventoryTest { ... }
 * </pre>
 */
public final class FalsimExtension implements BeforeTestExecutionCallback, TestWatcher {
    private static String name(ExtensionContext context) {
        return context.getRequiredTestClass().getSimpleName() + "." + context.getRequiredTestMethod().getName();
    }

    @Override
    public void beforeTestExecution(ExtensionContext context) {
        Falsim.testBegin(name(context));
    }

    @Override
    public void testSuccessful(ExtensionContext context) {
        Falsim.testEnd(name(context), Falsim.Result.PASS);
    }

    @Override
    public void testFailed(ExtensionContext context, Throwable cause) {
        Falsim.testEnd(name(context), Falsim.Result.FAIL);
    }

    @Override
    public void testAborted(ExtensionContext context, Throwable cause) {
        Falsim.testEnd(name(context), Falsim.Result.SKIP);
    }

    @Override
    public void testDisabled(ExtensionContext context, Optional<String> reason) {
        Falsim.testEnd(name(context), Falsim.Result.SKIP);
    }
}
