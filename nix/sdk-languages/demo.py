# The Python SDK's calls, for checks.sdk-languages.
import falsim_sdk as falsim

falsim.test_begin("python demo")
falsim.always(True, "python-holds")
for _ in range(2):
    falsim.always(False, "python-fails", "python said so")
falsim.sometimes(False, "python-sometimes")
falsim.unreachable("python-unreachable", "reached")
falsim.test_end("python demo", falsim.FAIL)
