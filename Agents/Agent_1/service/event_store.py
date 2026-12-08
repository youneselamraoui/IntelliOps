
class EventStore:

    def __init__(self):
        self.events = {}

    def add_events(self, events):
        for event in events:
            self.events[event.id] = event

    def get_all_events(self):
        return list(self.events.values())

    def get_events_count(self):
        return len(self.events)

    def clear(self):
        self.events.clear()
