#ifndef SDG16_RISK_H
#define SDG16_RISK_H

#include <stddef.h>

typedef enum { MODEL_IAAS, MODEL_PAAS, MODEL_SAAS } cloud_model_t;

typedef struct {
    const char *id;         // e.g., RM01
    const char *title;      // e.g., Data breach
    const char *desc;       // brief description
    int likelihood;         // 1..5
    int impact;             // 1..5
    const char *controls;   // mitigation suggestions
} risk_item_t;

typedef struct {
    cloud_model_t model;
    const risk_item_t *items;
    size_t count;
} risk_matrix_t;

const risk_matrix_t *get_preset(cloud_model_t m);
const char *model_name(cloud_model_t m);

// Output helpers
int write_csv(const risk_matrix_t *rm, const char *path);
int write_md(const risk_matrix_t *rm, const char *path);
void print_heatmap(const risk_matrix_t *rm);

#endif // SDG16_RISK_H
