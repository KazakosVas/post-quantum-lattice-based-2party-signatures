"""Threaded party setup for the distributed signing protocol."""

import threading
import time

try:
    from .signing import sign
    from .verification import verify
except ImportError:
    from signing import sign
    from verification import verify


class SigningSession:
    """Shared synchronization state for one signing session."""

    def __init__(self, party_count, message=None, run_sign=False, run_verify=False):
        self.party_count = party_count  # Number of party threads.
        self.message = message  # Message for the signing session.
        self.signature = None
        self.run_sign = run_sign  # Whether PartyThread.run calls sign.
        self.run_verify = run_verify     # Whether PartyThread.run calls verify.
        self.message_condition = threading.Condition()  # Coordinates inbox reads and writes.
        self.inboxes = {}  # One inbox per party.
        self.start_barrier = threading.Barrier(party_count)  # Wait until all parties are ready.
        self.round_barrier = threading.Barrier(party_count)  # Reusable wait point for signing rounds.
        self.finish_barrier = threading.Barrier(party_count)  # Wait before each thread exits.
        self.messages_sent = 0  # Number of point-to-point messages sent.
        self.messages_by_label = {}  # Communication grouped by protocol label.

        for party_id in range(1, party_count + 1):
            self.inboxes[party_id] = []  # Messages addressed to this party.

    def broadcast(self, sender_id, label, value):
        """Send the same message to every other party."""

        with self.message_condition:
            for receiver_id in range(1, self.party_count + 1):
                if receiver_id != sender_id:
                    message = (sender_id, label, value)
                    self.inboxes[receiver_id].append(message)
                    self.messages_sent += 1
                    self.messages_by_label[label] = self.messages_by_label.get(label, 0) + 1

            self.message_condition.notify_all()

    def communication_summary(self):
        """Return communication counters for the current signing session."""

        return {
            "messages_sent": self.messages_sent,
            "messages_by_label": dict(self.messages_by_label),
        }

    def receive_from_party(self, receiver_id, sender_id, label, timeout=None):
        """Receive one message with a label from one party."""

        end_time = None
        if timeout is not None:
            end_time = time.monotonic() + timeout

        with self.message_condition:
            while True:
                inbox = self.inboxes[receiver_id]

                for index in range(len(inbox)):
                    message_sender_id, message_label, message_value = inbox[index]
                    if message_sender_id == sender_id and message_label == label:
                        inbox.pop(index)
                        return message_value

                if timeout is None:
                    self.message_condition.wait()
                else:
                    remaining = end_time - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("timed out waiting for message")
                    self.message_condition.wait(remaining)

    def receive_from_all(self, receiver_id, label, timeout=None):
        """Receive one message with the same label from every other party."""

        values = {}
        start_time = time.monotonic()

        for sender_id in range(1, self.party_count + 1):
            if sender_id == receiver_id:
                continue

            remaining = None
            if timeout is not None:
                elapsed = time.monotonic() - start_time
                remaining = timeout - elapsed
                if remaining <= 0:
                    raise TimeoutError("timed out waiting for messages")

            values[sender_id] = self.receive_from_party(receiver_id, sender_id, label, remaining)

        return values


class PartyThread(threading.Thread):
    """One local thread representing one protocol party."""

    def __init__(self, party_share, public_key, abar, params, session, debug=False):
        thread_name = "P" + str(party_share.party_id)  # Thread name matches the party id.
        threading.Thread.__init__(self, name=thread_name)

        self.party_id = party_share.party_id  # j.
        self.secret_share = party_share.secret_share  # s_j.
        self.public_share = party_share.public_share  # t_j.
        self.public_key = public_key  # pk = (A, t).
        self.abar = abar  # Abar = [A | I].
        self.params = params  # Public parameters.
        self.session = session  # Shared synchronization state.
        self.signature_share = None  # Output returned by sign.
        self.signature_verify_result = None 
        self.error = None  # Stores an exception if this party fails.
        self.debug = debug #A debug mode

    def broadcast(self, label, value):
        """Send a message to every other party."""

        self.session.broadcast(self.party_id, label, value)

    def receive_from_all(self, label, timeout=None):
        """Receive one message with this label from every other party."""

        return self.session.receive_from_all(self.party_id, label, timeout)

    def wait_for_all(self):
        """Wait until every party reaches the same round point."""

        self.session.round_barrier.wait()

    def run(self):
        """Start the party and wait for the other parties."""

        try:
            self.session.start_barrier.wait()  # All parties begin the session together.

            if self.session.run_sign:
                self.signature = sign(self, self.secret_share, self.public_key, self.session.message, self.params, debug=self.debug)
            if self.session.run_verify:
                self.signature_verify_result = verify(self.session.message, self.signature, self.public_key, self.params)
                if self.debug:
                    print(f"[{self.name}] Verification result: {self.signature_verify_result}")

            self.session.finish_barrier.wait()  # All parties finish the session together.
        except Exception as error:
            self.error = error
            self.session.start_barrier.abort()
            self.session.round_barrier.abort()
            self.session.finish_barrier.abort()


def create_party_threads(keygen_result, session, debug=False):
    """Create one PartyThread for every party from DS2.Gen output."""

    party_threads = []

    for party_share in keygen_result.party_shares:
        party_thread = PartyThread(
            party_share,
            keygen_result.public_key,
            keygen_result.abar,
            keygen_result.params,
            session,
            debug
        )
        party_threads.append(party_thread)

    return party_threads
