# The Python SDK's calls, for checks.sdk-languages.
import falsum_sdk as falsum

falsum.test_begin("python demo")
falsum.always(True, "python-holds")
for _ in range(2):
    falsum.always(False, "python-fails", "python said so")
falsum.sometimes(False, "python-sometimes")
falsum.unreachable("python-unreachable", "reached")
falsum.test_end("python demo", falsum.FAIL)
