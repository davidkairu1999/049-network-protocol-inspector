#include "faults.h"
#include <stdio.h>
int inspector_cli_main(int argc, char **argv);
int main(int argc, char **argv)
{
    inspector_fault_mode(getenv("P100_INSPECTOR_FAULT"));
    int status = inspector_cli_main(argc, argv);
    if (!inspector_fault_clean()) {
        fputs("test ownership imbalance\n", stderr);
        return 99;
    }
    return status;
}
