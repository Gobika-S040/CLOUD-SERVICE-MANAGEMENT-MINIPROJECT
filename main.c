#include "risk.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static void usage(const char *prog){
    fprintf(stderr,
        "Usage: %s --model <iaas|paas|saas> [--csv out.csv] [--md out.md] [--heatmap]\n",
        prog);
}

static int parse_model(const char *s, cloud_model_t *m){
    if (_stricmp(s, "iaas")==0){ *m = MODEL_IAAS; return 0; }
    if (_stricmp(s, "paas")==0){ *m = MODEL_PAAS; return 0; }
    if (_stricmp(s, "saas")==0){ *m = MODEL_SAAS; return 0; }
    return -1;
}

int main(int argc, char **argv){
    const char *csv = NULL, *md = NULL; int heat = 0; cloud_model_t model; int have_model=0;
    for (int i=1;i<argc;i++){
        if (strcmp(argv[i], "--model")==0 && i+1<argc){ if (parse_model(argv[++i], &model)!=0){ usage(argv[0]); return 1; } have_model=1; }
        else if (strcmp(argv[i], "--csv")==0 && i+1<argc){ csv = argv[++i]; }
        else if (strcmp(argv[i], "--md")==0 && i+1<argc){ md = argv[++i]; }
        else if (strcmp(argv[i], "--heatmap")==0){ heat = 1; }
        else { usage(argv[0]); return 1; }
    }
    if (!have_model){ usage(argv[0]); return 1; }

    const risk_matrix_t *rm = get_preset(model);
    if (!rm){ fprintf(stderr, "Unknown model\n"); return 1; }

    int wrote = 0;
    if (csv){ if (write_csv(rm, csv)!=0){ fprintf(stderr, "Failed to write %s\n", csv); return 2; } printf("Wrote %s\n", csv); wrote++; }
    if (md){ if (write_md(rm, md)!=0){ fprintf(stderr, "Failed to write %s\n", md); return 2; } printf("Wrote %s\n", md); wrote++; }
    if (heat || (!csv && !md)){ print_heatmap(rm); }
    if (!wrote && !heat){
        // Default to stdout CSV if no flags given (but model present)
        write_csv(rm, "-" ); // not implemented: just inform
    }
    return 0;
}
