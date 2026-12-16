"""Post-hoc timing projections cannot move the service deadline or credit a missing reply."""
import unittest

import deadline_stages as stages


class DeadlineTests(unittest.TestCase):
    def test_equality_is_late_and_classes_are_exclusive(self):
        t = stages.Stages()
        t.add([(0,100,101,102),(1,5,100,101),(2,5,10,100),(3,5,10,99)],100)
        self.assertEqual(t.result(4,3,1,1),
                         dict(on_time=1,dispatch=1,receive=1,verify=1,streaks=1,longest=1))
        for args in ((4,2,1,1),(5,3,1,1),(4,3,0,1),(4,3,1,2)):
            with self.assertRaises(ValueError):
                t.result(*args)

    def test_late_groups_are_consecutive_only_within_a_window(self):
        t = stages.Stages()
        for x in (10,14,4,7,12,13,11):
            t.add([(0,1,2,x)],10)
        self.assertEqual(t.result(7,5,5,7),
                         dict(on_time=2,dispatch=0,receive=0,verify=5,streaks=2,longest=3))
        with self.assertRaises(ValueError):
            t.add([(0,5,5,6)],10)


if __name__ == "__main__":
    unittest.main()
