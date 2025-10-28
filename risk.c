#include "risk.h"
#include <stdio.h>

#define N(a) (sizeof(a)/sizeof((a)[0]))

static const risk_item_t IAAST[] = {
    {"RM01","Data breach","Unauthorized access to customer VMs/storage",4,5,"Encrypt at rest/in transit; IAM hardening; monitoring"},
    {"RM02","Misconfiguration","Open security groups, improper ACLs",4,4,"Templates, IaC linting, least privilege"},
    {"RM03","Availability outage","Compute/storage/network failure",3,5,"Multi-AZ, backups, autoscaling, DR"},
    {"RM04","Insider threat","Abuse of privileged access",2,4,"RBAC, segregation of duties, logging"},
    {"RM05","Key management","Loss/theft of keys",3,4,"HSM/KMS, rotation, vaulting"}
};

static const risk_item_t PAAST[] = {
    {"RM01","API abuse","Abuse of platform APIs",3,4,"Rate limiting, authZ, WAF"},
    {"RM02","Dependency risk","Vulnerable runtimes/frameworks",3,4,"SBOM, patching, SCA"},
    {"RM03","Multi-tenancy leak","Tenant isolation failure",2,5,"Isolation controls, sandboxing, testing"},
    {"RM04","Service quota","Unexpected throttling/limits",3,3,"Capacity planning, retries"},
    {"RM05","Supply chain","Compromised images/builds",2,5,"Signed builds, provenance, attestation"}
};

static const risk_item_t SAAST[] = {
    {"RM01","Account takeover","Phishing/credential stuffing",4,4,"MFA, anomaly detection, password policy"},
    {"RM02","Data residency","Non-compliant data location",2,4,"Geo-fencing, DPA, encryption"},
    {"RM03","Availability SLA","SaaS outage impacting users",3,4,"SLA review, BCP, multi-vendor"},
    {"RM04","Privacy breach","PII exposure via SaaS",3,5,"DLP, access reviews, privacy controls"},
    {"RM05","Vendor lock-in","High switching cost",2,3,"Portability strategy, export tools"}
};

static const risk_matrix_t IAAS = { MODEL_IAAS, IAAST, N(IAAST) };
static const risk_matrix_t PAAS = { MODEL_PAAS, PAAST, N(PAAST) };
static const risk_matrix_t SAAS = { MODEL_SAAS, SAAST, N(SAAST) };

const risk_matrix_t *get_preset(cloud_model_t m){
    switch(m){
        case MODEL_IAAS: return &IAAS;
        case MODEL_PAAS: return &PAAS;
        case MODEL_SAAS: return &SAAS;
        default: return NULL;
    }
}

const char *model_name(cloud_model_t m){
    switch(m){
        case MODEL_IAAS: return "IaaS";
        case MODEL_PAAS: return "PaaS";
        case MODEL_SAAS: return "SaaS";
        default: return "?";
    }
}

static const char *level(int score){
    if (score >= 20) return "Extreme";
    if (score >= 12) return "High";
    if (score >= 6)  return "Medium";
    return "Low";
}

int write_csv(const risk_matrix_t *rm, const char *path){
    FILE *f = fopen(path, "w"); if (!f) return -1;
    fprintf(f, "Model,%s\n", model_name(rm->model));
    fprintf(f, "ID,Title,Likelihood,Impact,Score,Level,Controls\n");
    for (size_t i=0;i<rm->count;i++){
        int score = rm->items[i].likelihood * rm->items[i].impact;
        fprintf(f, "%s,%s,%d,%d,%d,%s,%s\n", rm->items[i].id, rm->items[i].title,
                rm->items[i].likelihood, rm->items[i].impact, score, level(score), rm->items[i].controls);
    }
    fclose(f); return 0;
}

int write_md(const risk_matrix_t *rm, const char *path){
    FILE *f = fopen(path, "w"); if (!f) return -1;
    fprintf(f, "# Risk Matrix (%s)\n\n", model_name(rm->model));
    fprintf(f, "| ID | Title | Likelihood | Impact | Score | Level | Controls |\n");
    fprintf(f, "|---|---|---:|---:|---:|---|---|\n");
    for (size_t i=0;i<rm->count;i++){
        int score = rm->items[i].likelihood * rm->items[i].impact;
        fprintf(f, "| %s | %s | %d | %d | %d | %s | %s |\n",
                rm->items[i].id, rm->items[i].title, rm->items[i].likelihood, rm->items[i].impact, score, level(score), rm->items[i].controls);
    }
    fclose(f); return 0;
}

void print_heatmap(const risk_matrix_t *rm){
    // 5x5 matrix with counts by LxI
    int grid[6][6] = {0};
    for (size_t i=0;i<rm->count;i++) grid[rm->items[i].likelihood][rm->items[i].impact]++;
    printf("Heatmap (Likelihood x Impact):\n");
    for (int l=5;l>=1;l--){
        for (int i=1;i<=5;i++) printf(" %2d", grid[l][i]);
        printf("\n");
    }
    printf("     1  2  3  4  5  (Impact)\n");
}
