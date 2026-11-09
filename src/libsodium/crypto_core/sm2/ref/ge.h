#ifndef sm2_ge_H
#define sm2_ge_H

#include <stdint.h>

#include "private/quirks.h"
#include "fe.h"

typedef struct {
    bn X;
    bn Y;
    bn Z;
} sm2_point;

typedef struct {
    bn x;
    bn y;
} sm2_affine;

void sm2_point_set_infinity(sm2_point *p);
int  sm2_point_is_infinity(const sm2_point *p);

void sm2_point_double(sm2_point *r, const sm2_point *p);
void sm2_point_add_affine(sm2_point *r, const sm2_point *p,
                          const sm2_affine *q);
void sm2_point_cmov(sm2_point *r, const sm2_point *a, uint64_t move);

void sm2_point_mul(sm2_point *r, const bn k, const sm2_affine *p);
void sm2_point_mul_generator(sm2_point *r, const bn k);

void sm2_point_to_affine(sm2_affine *r, const sm2_point *p);
int  sm2_point_on_curve(const sm2_affine *p);

#endif
