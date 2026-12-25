/* The C SDK's calls, for checks.sdk-languages. */
#include "falsim.h"

int main(void)
{
	falsim_test_begin("c demo");
	FALSIM_ALWAYS(1, "c-holds");
	for (int i = 0; i < 2; i++)
		FALSIM_ALWAYS(0, "c-fails", "%s said so", "c");
	FALSIM_SOMETIMES(0, "c-sometimes");
	FALSIM_UNREACHABLE("c-unreachable", "reached");
	falsim_test_end("c demo", FALSIM_FAIL);
	return 0;
}
