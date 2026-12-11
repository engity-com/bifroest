"""Exercise the shipped policies with temporary PAM stacks, never host logins."""

import ctypes
import ctypes.util
import os
from pathlib import Path
import sys
import tempfile
from unittest import skipUnless, TestCase


ROOT = Path(__file__).resolve().parents[1]


@skipUnless(sys.platform == 'linux' and os.environ.get('BIFROEST_TEST_NATIVE_PAM') == '1',
            'opt in to Linux-PAM fixture tests with BIFROEST_TEST_NATIVE_PAM=1')
class PamProfileTest(TestCase):
    @classmethod
    def setUpClass(cls):
        import pwd

        library = ctypes.util.find_library('pam')
        if not library:
            raise RuntimeError('Linux-PAM is required for the explicitly enabled fixture')
        cls.pam = ctypes.CDLL(library)
        if not hasattr(cls.pam, 'pam_start_confdir'):
            raise RuntimeError('pam_start_confdir is required for isolated fixture policies')
        cls.callback_type = ctypes.CFUNCTYPE(
            ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)

        class Conversation(ctypes.Structure):
            _fields_ = [('conv', cls.callback_type), ('appdata_ptr', ctypes.c_void_p)]

        cls.conversation_type = Conversation
        cls.pam.pam_start_confdir.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Conversation),
            ctypes.c_char_p, ctypes.POINTER(ctypes.c_void_p)]
        for operation in ('pam_authenticate', 'pam_acct_mgmt', 'pam_chauthtok',
                          'pam_open_session', 'pam_end'):
            function = getattr(cls.pam, operation)
            function.argtypes = [ctypes.c_void_p, ctypes.c_int]
            function.restype = ctypes.c_int
        cls.user = pwd.getpwuid(os.getuid()).pw_name if os.getuid() != 0 else pwd.getpwnam('nobody').pw_name

    def transaction(self, family, auth='pam_permit.so', account='pam_permit.so',
                    maintenance=False, profile_exists=True, fallback='pam_permit.so'):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        nologin = directory / 'nologin'
        if maintenance:
            nologin.write_text('fixture maintenance\n')
        policy = (ROOT / 'contrib/packages/linux' / ('pam-' + family)).read_text()
        self.assertEqual(1, policy.count('pam_nologin.so'))
        # Isolate the maintenance marker too; never depend on /run/nologin.
        policy = policy.replace('pam_nologin.so', 'pam_nologin.so file=' + str(nologin))
        if profile_exists:
            (directory / 'bifroest').write_text(policy)
        if family in ('debian', 'suse'):
            (directory / 'common-auth').write_text('auth required ' + auth + '\n')
            (directory / 'common-account').write_text('account required ' + account + '\n')
        else:
            stack = 'password-auth' if family == 'redhat' else 'system-remote-login'
            (directory / stack).write_text(
                'auth required ' + auth + '\naccount required ' + account + '\n')
            if family == 'redhat':
                (directory / 'postlogin').write_text('auth optional pam_permit.so\n')
        # A permissive "other" must not override explicit denied phases.
        (directory / 'other').write_text(
            'auth required ' + fallback + '\naccount required ' + fallback + '\n'
            'password required pam_permit.so\nsession required pam_permit.so\n')
        callback = self.callback_type(lambda *_: 19)  # Reject unexpected prompts.
        conversation = self.conversation_type(callback, None)
        handle = ctypes.c_void_p()
        result = self.pam.pam_start_confdir(
            b'bifroest', self.user.encode(), ctypes.byref(conversation),
            os.fsencode(directory), ctypes.byref(handle))
        self.assertEqual(0, result)
        # Keep callbacks alive until pam_end has completed.
        self.addCleanup(lambda: (self.pam.pam_end(handle, 0), conversation, callback))
        return handle

    def test_authentication_and_account_policy_are_both_applied(self):
        for family in ('debian', 'redhat', 'suse', 'archlinux'):
            with self.subTest(family=family):
                handle = self.transaction(family)
                self.assertEqual(0, self.pam.pam_authenticate(handle, 0))
                self.assertEqual(0, self.pam.pam_acct_mgmt(handle, 0))
                handle = self.transaction(family, auth='pam_deny.so')
                self.assertNotEqual(0, self.pam.pam_authenticate(handle, 0))
                handle = self.transaction(family, account='pam_deny.so')
                self.assertEqual(0, self.pam.pam_authenticate(handle, 0))
                self.assertNotEqual(0, self.pam.pam_acct_mgmt(handle, 0))

    def test_account_only_resumption_respects_nologin(self):
        for family in ('debian', 'redhat', 'suse', 'archlinux'):
            with self.subTest(family=family):
                handle = self.transaction(family, maintenance=True)
                self.assertNotEqual(0, self.pam.pam_acct_mgmt(handle, 0))

    def test_unsupported_password_and_session_phases_do_not_use_other(self):
        for family in ('debian', 'redhat', 'suse', 'archlinux'):
            with self.subTest(family=family):
                handle = self.transaction(family)
                self.assertNotEqual(0, self.pam.pam_chauthtok(handle, 0))
                self.assertNotEqual(0, self.pam.pam_open_session(handle, 0))

    def test_missing_profile_result_is_indistinguishable_from_system_other(self):
        explicit = self.transaction('debian', auth='pam_deny.so', account='pam_deny.so')
        missing = self.transaction('debian', profile_exists=False, fallback='pam_deny.so')
        for operation in (self.pam.pam_authenticate, self.pam.pam_acct_mgmt):
            denial = operation(explicit, 0)
            self.assertNotEqual(0, denial)
            self.assertEqual(denial, operation(missing, 0))
        permissive = self.transaction('debian', profile_exists=False)
        self.assertEqual(0, self.pam.pam_authenticate(permissive, 0))
        self.assertEqual(0, self.pam.pam_acct_mgmt(permissive, 0))
