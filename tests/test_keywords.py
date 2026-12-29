import unittest

from open_charging_cloud_totp import TotpConfig, TotpOptions, generate_totps, verify_totp


class KeywordTests(unittest.TestCase):
    def test_keywords(self):
        secret = "secure!Charging!"
        options = TotpOptions(secret)
        now = 1716423785000
        triple = generate_totps(secret, timestamp=now)
        self.assertEqual(generate_totps(options=options, timestamp=now), triple)
        self.assertEqual(generate_totps(shared_secret=secret, timestamp=now), triple)
        self.assertTrue(verify_totp(triple.current, options=options, timestamp=now))
        self.assertTrue(verify_totp(triple.current, shared_secret=secret, timestamp=now))
        with self.assertRaises(TypeError):
            generate_totps(secret, options=options)

    def test_legacy_config(self):
        data = {"sharedSecret": "secure!Charging!", "validityTime": 30.0}
        self.assertIs(type(TotpConfig.from_dict(data).to_dict()["validityTime"]), int)
