#!/usr/bin/env python3
"""Coefficients and error bound of the polynomial for exp(-r) on [0, log(2)) in src/sign/sampler.zig.

Remez in 60-digit arithmetic, coefficients rounded to f64, then the bound of those rounded
coefficients: the largest |p(r) - exp(-r)| on a grid of 40,000 steps, evaluated exactly, plus
max|E''| * step^2 / 8 for the points between. Needs mpmath. Usage: tools/exp_fit.py [degree]
"""
import math
import sys

import mpmath as mp

mp.mp.dps = 60
LOG2 = mp.log(2)
GRID = 40_000


def remez(degree, iterations=12):
    points = [LOG2 / 2 - LOG2 / 2 * mp.cos(mp.pi * k / (degree + 1)) for k in range(degree + 2)]
    coefficients = None
    for _ in range(iterations):
        rows = [[x**j for j in range(degree + 1)] + [(-1) ** i] for i, x in enumerate(points)]
        solution = mp.lu_solve(mp.matrix(rows), mp.matrix([mp.e ** (-x) for x in points]))
        coefficients = [solution[j] for j in range(degree + 1)]

        def error(x):
            return sum(c * x**j for j, c in enumerate(coefficients)) - mp.e ** (-x)

        grid = [LOG2 * i / 4000 for i in range(4001)]
        values = [error(x) for x in grid]
        extrema = [grid[0]]
        extrema += [grid[i] for i in range(1, 4000) if (values[i] - values[i - 1]) * (values[i + 1] - values[i]) <= 0]
        extrema.append(grid[-1])
        if len(extrema) != degree + 2:
            break
        points = extrema
    return coefficients


def bound(coefficients):
    step = LOG2 / GRID
    largest = mp.mpf(0)
    for i in range(GRID + 1):
        x = LOG2 * i / GRID
        largest = max(largest, abs(sum(mp.mpf(c) * x**j for j, c in enumerate(coefficients)) - mp.e ** (-x)))
    second = sum(abs(mp.mpf(c)) * j * (j - 1) * LOG2 ** max(j - 2, 0) for j, c in enumerate(coefficients) if j >= 2)
    return largest + (second + 1) * step * step / 8


def main():
    degree = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    coefficients = [float(c) for c in remez(degree)]
    for c in coefficients:
        mantissa, exponent = math.frexp(c)
        integer = int(mantissa * 2**53)
        assert integer * 2.0 ** (exponent - 53) == c
        print(f"    scaled({integer}, {exponent - 53}),")
    total = bound(coefficients)
    print(f"bound {mp.nstr(total, 6)} = 2^{mp.nstr(mp.log(total, 2), 6)}")


if __name__ == "__main__":
    main()
