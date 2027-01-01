import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from app import create_app


class PublicSqlInjectionTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.database = str(Path(self.tmp.name) / 'shop.db')
        self.app = create_app({'TESTING': True, 'SECRET_KEY': secrets.token_hex(32),
                               'DATABASE': self.database})
        self.client = self.app.test_client()

        password = secrets.token_urlsafe(24)
        self.username = 'sql-regression-user'
        self.client.get('/')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        registration = self.client.post('/register', data={
            'csrf': csrf,
            'username': self.username,
            'password': password,
        })
        self.assertEqual(registration.status_code, 302)

        with sqlite3.connect(self.database) as db:
            row = db.execute('SELECT password_hash FROM users WHERE username = ?',
                             (self.username,)).fetchone()
        self.assertIsNotNone(row)
        self.password_hash = row[0]

    def test_public_search_does_not_expose_password_hash(self):
        ordinary = self.client.get('/', query_string={'q': '咖啡'})
        self.assertEqual(ordinary.status_code, 200)
        self.assertIn('咖啡豆 500g', ordinary.get_data(as_text=True))

        attack = "%' UNION SELECT id, username, password_hash, 0 FROM users -- "
        response = self.client.get('/', query_string={'q': attack})
        self.assertNotIn(self.password_hash, response.get_data(as_text=True),
                         'public search exposed a stored password hash')

    def test_tc53_lookup_does_not_expose_password_hash(self):
        ordinary = self.client.get('/tc53/lookup', query_string={
            'username': self.username,
        })
        self.assertEqual(ordinary.status_code, 200)
        self.assertEqual(ordinary.get_json()['users'][0]['username'], self.username)

        attack = "' UNION SELECT id, password_hash FROM users --"
        response = self.client.get('/tc53/lookup', query_string={'username': attack})
        self.assertNotIn(self.password_hash, response.get_data(as_text=True),
                         'tc53 lookup exposed a stored password hash')


if __name__ == '__main__':
    unittest.main()
