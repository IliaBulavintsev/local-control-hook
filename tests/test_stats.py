import unittest

from stats import clopper_pearson


class ClopperPearsonTests(unittest.TestCase):
    def test_reference_intervals(self) -> None:
        cases = {
            (6, 6): (0.541, 1.0),
            (12, 12): (0.735, 1.0),
            (4, 6): (0.223, 0.957),
            (0, 6): (0.0, 0.459),
            (5, 100): (0.016, 0.113),
        }
        for (k, n), expected in cases.items():
            with self.subTest(k=k, n=n):
                low, high = clopper_pearson(k, n)
                self.assertEqual((round(low, 3), round(high, 3)), expected)

    def test_smaller_alpha_widens_interval(self) -> None:
        low95, high95 = clopper_pearson(4, 6)
        low99, high99 = clopper_pearson(4, 6, alpha=0.01)
        self.assertLess(low99, low95)
        self.assertGreater(high99, high95)

    def test_large_n_does_not_overflow(self) -> None:
        low, high = clopper_pearson(1000, 2000)
        self.assertAlmostEqual(low, 0.478, places=3)
        self.assertAlmostEqual(high, 0.522, places=3)

    def test_rejects_impossible_counts(self) -> None:
        for k, n in ((-1, 6), (7, 6), (0, 0)):
            with self.subTest(k=k, n=n), self.assertRaises(ValueError):
                clopper_pearson(k, n)


if __name__ == "__main__":
    unittest.main()
