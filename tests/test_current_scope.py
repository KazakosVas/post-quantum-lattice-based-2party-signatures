import threading
import unittest

import numpy as np

import distributed_pq_signatures.party as party_module
from distributed_pq_signatures import ProjectParameters, SigningSession, create_party_threads, ds2_keygen
from distributed_pq_signatures.keygen import (
    key_pair_generation,
    matrix_generation,
    sample_matrix_share,
    sample_secret_share,
    verify_h1_commitments,
    verify_h2_commitments,
)
from distributed_pq_signatures.polynomialrings import (
    centered_mod_q,
    make_abar,
    matrix_vector_mul,
    mod_q,
    negacyclic_mul,
)
from distributed_pq_signatures.random_oracles import h1_matrix_commitment, h2_public_share_commitment


def reference_negacyclic_mul(a, b, q):
    degree = len(a)
    result = [0] * degree

    for i in range(degree):
        for j in range(degree):
            product = int(a[i]) * int(b[j])
            exponent = i + j

            if exponent < degree:
                result[exponent] += product
            else:
                result[exponent - degree] -= product

    return np.array([value % q for value in result], dtype=np.int64)


class PolynomialRingTests(unittest.TestCase):
    def test_mod_q_handles_negative_values(self):
        q = 17
        values = np.array([-18, -1, 0, 1, 17, 18], dtype=np.int64)
        expected = np.array([16, 16, 0, 1, 0, 1], dtype=np.int64)
        self.assertTrue(np.array_equal(mod_q(values, q), expected))

    def test_centered_mod_q(self):
        q = 17
        values = np.array([0, 1, 8, 9, 16], dtype=np.int64)
        expected = np.array([0, 1, 8, -8, -1], dtype=np.int64)
        self.assertTrue(np.array_equal(centered_mod_q(values, q), expected))

    def test_negacyclic_wraparound(self):
        q = 17
        x_cubed = np.array([0, 0, 0, 1], dtype=np.int64)
        x = np.array([0, 1, 0, 0], dtype=np.int64)
        expected = np.array([16, 0, 0, 0], dtype=np.int64)
        self.assertTrue(np.array_equal(negacyclic_mul(x_cubed, x, q), expected))

    def test_negacyclic_mul_avoids_large_coefficient_overflow(self):
        q = (2**32) + 15
        a = np.array([q - 1], dtype=np.int64)
        b = np.array([q - 1], dtype=np.int64)
        expected = np.array([1], dtype=np.int64)
        self.assertTrue(np.array_equal(negacyclic_mul(a, b, q), expected))

    def test_negacyclic_mul_matches_reference(self):
        q = (2**32) + 15
        a = np.array([q - 1, 2, 0, 7], dtype=np.int64)
        b = np.array([3, q - 2, 4, 1], dtype=np.int64)
        expected = reference_negacyclic_mul(a, b, q)
        self.assertTrue(np.array_equal(negacyclic_mul(a, b, q), expected))

    def test_make_abar_places_identity_block(self):
        q = 97
        public_random_matrix = np.arange(8, dtype=np.int64).reshape(1, 2, 4)
        abar = make_abar(public_random_matrix, k=1, l=2, degree=4, q=q)

        self.assertEqual(abar.shape, (1, 3, 4))
        self.assertTrue(np.array_equal(abar[:, :2, :], public_random_matrix))
        self.assertTrue(np.array_equal(abar[0, 2], np.array([1, 0, 0, 0], dtype=np.int64)))

    def test_matrix_vector_mul_identity_block(self):
        q = 97
        public_random_matrix = np.zeros((1, 1, 4), dtype=np.int64)
        abar = make_abar(public_random_matrix, k=1, l=1, degree=4, q=q)
        vector = np.array([[5, 6, 7, 8], [9, 10, 11, 12]], dtype=np.int64)
        result = matrix_vector_mul(abar, vector, q)

        self.assertTrue(np.array_equal(result[0], vector[1]))


class RandomOracleTests(unittest.TestCase):
    def test_h1_is_deterministic_and_has_expected_length(self):
        params = ProjectParameters()
        matrix_share = sample_matrix_share(params)

        first = h1_matrix_commitment(matrix_share, 1, params.random_oracle_l1_bits)
        second = h1_matrix_commitment(matrix_share, 1, params.random_oracle_l1_bits)

        self.assertEqual(first, second)
        self.assertEqual(len(first), params.random_oracle_l1_bits // 8)

    def test_h1_changes_with_party_id(self):
        params = ProjectParameters()
        matrix_share = sample_matrix_share(params)

        p1 = h1_matrix_commitment(matrix_share, 1, params.random_oracle_l1_bits)
        p2 = h1_matrix_commitment(matrix_share, 2, params.random_oracle_l1_bits)

        self.assertNotEqual(p1, p2)

    def test_h2_is_deterministic_and_has_expected_length(self):
        params = ProjectParameters()
        public_share = np.zeros((params.matrix_rows_k, params.polynomial_degree), dtype=np.int64)

        first = h2_public_share_commitment(public_share, 1, params.random_oracle_l2_bits)
        second = h2_public_share_commitment(public_share, 1, params.random_oracle_l2_bits)

        self.assertEqual(first, second)
        self.assertEqual(len(first), params.random_oracle_l2_bits // 8)


class KeygenTests(unittest.TestCase):
    def setUp(self):
        self.params = ProjectParameters()
        self.q = self.params.modulus_q

    def test_sample_matrix_share_shape_and_range(self):
        matrix_share = sample_matrix_share(self.params)

        self.assertEqual(
            matrix_share.shape,
            (self.params.matrix_rows_k, self.params.matrix_cols_l, self.params.polynomial_degree),
        )
        self.assertTrue(np.all(matrix_share >= 0))
        self.assertTrue(np.all(matrix_share < self.q))

    def test_sample_secret_share_shape_and_range(self):
        secret_share = sample_secret_share(self.params)

        self.assertEqual(secret_share.shape, (self.params.secret_vector_length, self.params.polynomial_degree))
        self.assertTrue(np.all(secret_share >= -self.params.secret_infinity_norm_nu))
        self.assertTrue(np.all(secret_share <= self.params.secret_infinity_norm_nu))

    def test_matrix_generation_outputs_public_random_matrix_and_abar(self):
        matrix_shares, h1_commitments, public_random_matrix, abar = matrix_generation(self.params)

        self.assertEqual(len(matrix_shares), self.params.party_count)
        self.assertEqual(len(h1_commitments), self.params.party_count)
        self.assertTrue(np.array_equal(public_random_matrix, mod_q(np.sum(matrix_shares, axis=0), self.q)))
        self.assertTrue(np.array_equal(abar[:, : self.params.matrix_cols_l, :], public_random_matrix))
        self.assertEqual(abar[0, self.params.matrix_cols_l, 0], 1)

    def test_invalid_h1_commitment_fails(self):
        matrix_shares, h1_commitments, _, _ = matrix_generation(self.params)
        h1_commitments[0] = b"bad"

        with self.assertRaises(ValueError):
            verify_h1_commitments(matrix_shares, h1_commitments, self.params)

    def test_key_pair_generation_outputs_combined_public_key(self):
        _, _, _, abar = matrix_generation(self.params)
        secret_shares, public_shares, h2_commitments, public_t = key_pair_generation(self.params, abar)

        self.assertEqual(len(secret_shares), self.params.party_count)
        self.assertEqual(len(public_shares), self.params.party_count)
        self.assertEqual(len(h2_commitments), self.params.party_count)
        self.assertTrue(np.array_equal(public_t, mod_q(np.sum(public_shares, axis=0), self.q)))

    def test_invalid_h2_commitment_fails(self):
        _, _, _, abar = matrix_generation(self.params)
        _, public_shares, h2_commitments, _ = key_pair_generation(self.params, abar)
        h2_commitments[0] = b"bad"

        with self.assertRaises(ValueError):
            verify_h2_commitments(public_shares, h2_commitments, self.params)

    def test_ds2_keygen_combined_key_equation(self):
        result = ds2_keygen(self.params)
        total_secret = np.zeros_like(result.party_shares[0].secret_share)

        for party_share in result.party_shares:
            total_secret += party_share.secret_share

        expected_t = matrix_vector_mul(result.abar, total_secret, self.q)
        self.assertTrue(np.array_equal(expected_t, result.public_key.public_t))


class PartyThreadTests(unittest.TestCase):
    def setUp(self):
        self.params = ProjectParameters()
        self.keygen_result = ds2_keygen(self.params)

    def test_session_broadcast_and_receive_from_all(self):
        session = SigningSession(self.params.party_count)
        session.broadcast(1, "label", "hello")
        received = session.receive_from_all(2, "label", timeout=1)

        self.assertEqual(received, {1: "hello"})

    def test_receive_from_all_times_out(self):
        session = SigningSession(self.params.party_count)

        with self.assertRaises(TimeoutError):
            session.receive_from_all(1, "missing", timeout=0.01)

    def test_create_party_threads_initial_knowledge(self):
        session = SigningSession(self.params.party_count)
        threads = create_party_threads(self.keygen_result, session)

        self.assertEqual(len(threads), self.params.party_count)

        for index, thread in enumerate(threads):
            party_share = self.keygen_result.party_shares[index]
            self.assertEqual(thread.party_id, party_share.party_id)
            self.assertIs(thread.secret_share, party_share.secret_share)
            self.assertIs(thread.public_share, party_share.public_share)
            self.assertIs(thread.public_key, self.keygen_result.public_key)
            self.assertIs(thread.abar, self.keygen_result.abar)

    def test_threads_can_exchange_broadcast_messages(self):
        old_sign = party_module.sign

        def test_sign(party, message, session, params):
            party.broadcast("round", party.party_id)
            values = party.receive_from_all("round", timeout=2)
            party.wait_for_all()
            return values

        party_module.sign = test_sign
        try:
            session = SigningSession(self.params.party_count, message=b"test", run_sign=True)
            threads = create_party_threads(self.keygen_result, session)

            for thread in threads:
                thread.start()

            for thread in threads:
                thread.join()
                self.assertIsNone(thread.error)

            self.assertEqual(threads[0].signature_share, {2: 2})
            self.assertEqual(threads[1].signature_share, {1: 1})
        finally:
            party_module.sign = old_sign

    def test_thread_error_is_recorded(self):
        old_sign = party_module.sign

        def failing_sign(party, message, session, params):
            raise RuntimeError("failure")

        party_module.sign = failing_sign
        try:
            session = SigningSession(self.params.party_count, message=b"test", run_sign=True)
            threads = create_party_threads(self.keygen_result, session)

            for thread in threads:
                thread.start()

            for thread in threads:
                thread.join()

            self.assertTrue(any(thread.error is not None for thread in threads))
        finally:
            party_module.sign = old_sign


if __name__ == "__main__":
    unittest.main()
