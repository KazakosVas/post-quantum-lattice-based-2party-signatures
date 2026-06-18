"""Project 2 parameters from the assignment."""

from math import sqrt


class ProjectParameters:
    """Simple container for the public parameters."""

    def __init__(self):
        self.party_count = 2  # n: two parties P1 and P2.
        self.random_oracle_l1_bits = 256  # l1: output length of H1.
        self.random_oracle_l2_bits = 256  # l2: output length of H2.
        self.random_oracle_l4_bits = 256  # l4: output length of H4.

        self.polynomial_degree = 256  # N: degree of X^N + 1.
        self.modulus_q = (2**32) + 15  # q: coefficient modulus for R_q.
        self.matrix_rows_k = 1  # k: number of rows in A.
        self.matrix_cols_l = 4  # l: number of columns in A.

        self.challenge_weight_kappa = 60  # kappa: number of non-zero challenge coefficients.
        self.secret_infinity_norm_nu = 1  # nu: secret coefficients are in {-1, 0, 1}.

        self.gaussian_norm_T = 1920  # T: norm parameter listed in the assignment.
        self.abort_t = 0.5  # t: rejection-sampling parameter.
        self.rejection_alpha = 2.0  # alpha: rejection-sampling parameter.
        self.expected_restarts_M = 2.7387  # M: expected restart factor.
        self.gaussian_sigma = 3840.0  # sigma: Gaussian standard deviation.
        self.gaussian_s = 9625.5  # s: Gaussian parameter from the assignment.
        self.tail_gamma = 2.0  # gamma: tail-bound multiplier.

        self.secret_vector_length = self.matrix_cols_l + self.matrix_rows_k  # l + k.

        self.share_l2_bound_B = self.tail_gamma * self.gaussian_sigma * sqrt(
            self.polynomial_degree * self.secret_vector_length
        )  # B = gamma * sigma * sqrt(N * (l + k)).

        self.combined_l2_bound_Bn = sqrt(self.party_count) * self.share_l2_bound_B  # Bn = sqrt(n) * B.

        self.assignment_T_check = (
            self.challenge_weight_kappa
            * self.secret_infinity_norm_nu
            * sqrt(self.polynomial_degree * self.matrix_cols_l)
        )  # kappa * nu * sqrt(N * l), equal to 1920.
        
        # OUR PARAMETERS
        self.m = 2
        self.m_prime = 2 * self.m

        self.commitment_randomness_l2_bound = (
            self.tail_gamma
            * self.gaussian_sigma
            * sqrt(self.polynomial_degree * self.m_prime * self.party_count)
        )  # Commitment opening bound for aggregated randomness r.
