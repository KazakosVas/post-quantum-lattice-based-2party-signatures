"""Basic arithmetic in R_q = Z_q[X] / (X^N + 1)."""

import numpy as np


def mod_q(values, q):
    """Reduce coefficients modulo q."""

    return np.mod(values, q).astype(np.int64)


def centered_mod_q(values, q):
    """Reduce coefficients into the centered interval around zero."""

    reduced = mod_q(values, q)  # First reduce into {0, ..., q - 1}.
    half_q = q // 2  # Coefficients above q/2 represent negative values.
    return np.where(reduced > half_q, reduced - q, reduced).astype(np.int64)


def sample_uniform_poly(degree, q):
    """Sample one polynomial uniformly from R_q."""

    return np.random.randint(0, q, size=degree, dtype=np.int64)


def sample_small_poly(degree, infinity_norm):
    """Sample one polynomial from S_eta."""

    return np.random.randint(
        -infinity_norm,
        infinity_norm + 1,
        size=degree,
        dtype=np.int64,
    )  # Coefficients are in [-eta, eta].


def negacyclic_mul(a, b, q):
    """Multiply two polynomials modulo X^N + 1 and q."""

    a = np.asarray(a, dtype=np.int64)  # First polynomial coefficients.
    b = np.asarray(b, dtype=np.int64)  # Second polynomial coefficients.
    degree = a.shape[0]  # N: number of coefficients.
    result = [0] * degree  # Python integers avoid overflow for products near q.

    for i in range(degree):
        for j in range(degree):
            try:
                product = int(a[i]) * int(b[j])  # Coefficient product in Z.
            except ValueError as e:
                print(f"Error {e}")
            exponent = i + j  # Power of X before reducing by X^N + 1.

            if exponent < degree:
                result[exponent] += product
            else:
                result[exponent - degree] -= product  # X^N = -1.

    return mod_q(np.array(result, dtype=object), q)  # Work in Z_q.


def matrix_vector_mul(matrix, vector, q):
    """Multiply a matrix by a vector over R_q."""

    rows, cols, degree = matrix.shape  # Matrix dimensions over the ring.
    output = np.zeros((rows, degree), dtype=np.int64)  # One polynomial per matrix row.

    for row in range(rows):
        total = np.zeros(degree, dtype=np.int64)  # Sum of A[row][col] * vector[col].

        for col in range(cols):
            product = negacyclic_mul(matrix[row, col], vector[col], q)  # Ring multiplication.
            total = total + product  # Add this column's contribution.

        output[row] = mod_q(total, q)  # Reduce the row sum modulo q.

    return output

def scalar_vector_mul(poly, vector, q):
    """Multiply a single polynomial by each polynomial in a vector over R_q."""
    degree = len(poly)
    for v in vector:
        print(v)

    return np.array(
        [negacyclic_mul(poly.T, v, q) for v in vector]            
                    , dtype=object)

def make_abar(public_random_matrix, k, l, degree, q):
    """Build Abar = [A | I]."""

    abar = np.zeros((k, l + k, degree), dtype=np.int64)  # Abar has k rows and l+k columns.
    abar[:, :l, :] = mod_q(public_random_matrix, q)  # Left block is A.

    for i in range(k):
        abar[i, l + i, 0] = 1  # Right block is the identity matrix over R_q.

    return abar

def sample_discrete_gaussian_poly(degree, sigma):
    """
    Sample one polynomial from the discrete Gaussian distribution D_s.
    """
    continuous_samples = np.random.normal(loc=0.0, scale=sigma, size=degree)
    # Round
    return np.round(continuous_samples).astype(np.int64)