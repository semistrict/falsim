/* The C SDK's calls, for checks.sdk-languages. */
#include "falsum.h"

int main(void)
{
	falsum_test_begin("c demo");
	FALSUM_ALWAYS(1, "c-holds");
	for (int i = 0; i < 2; i++)
		FALSUM_ALWAYS(0, "c-fails", "%s said so", "c");
	FALSUM_SOMETIMES(0, "c-sometimes");
	FALSUM_UNREACHABLE("c-unreachable", "reached");
	falsum_test_end("c demo", FALSUM_FAIL);
	return 0;
}
