"""
SentinelShield3
Detection Engine

Central detection engine.
"""

from __future__ import annotations

from app.core.event_bus import event_bus
from app.core.logger import get_logger

logger = get_logger(__name__)


class DetectionEngine:
    """
    Coordinates all detection modules.
    """

    def __init__(self):

        self.detectors = []

    def register_detector(self, detector):

        self.detectors.append(detector)

        logger.info(
            "Registered detector: %s",
            detector.name,
        )

    def process_event(
        self,
        event: dict,
    ):

        alerts = []

        for detector in self.detectors:

            try:

                result = detector.detect(event)

                if result:

                    alerts.extend(result)

            except Exception as error:

                logger.exception(error)

        return alerts

    def start(self):

        logger.info(
            "Detection Engine Started"
        )

        event_bus.subscribe(
            "network_connection",
            self._network_event,
        )

        event_bus.subscribe(
            "packet_detected",
            self._packet_event,
        )

        event_bus.subscribe(
            "process_detected",
            self._process_event,
        )

        event_bus.subscribe("file_changed", self._file_event)
        event_bus.subscribe("web.access", self._web_event)
        event_bus.subscribe("syslog.auth", self._auth_event)
        event_bus.subscribe("log_event", self._log_event)

    def _log_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _network_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _packet_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _process_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _file_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _web_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _auth_event(self, event):
        self._handle_alerts(self.process_event(event))

    def _handle_alerts(self, alerts):
        if not alerts:
            return
            
        from app.database.database import db_session
        from app.database.models import Alert
        
        with db_session() as db:
            for alert_data in alerts:
                # Add status "new" by default
                alert_data["status"] = "new"
                db_alert = Alert(**alert_data)
                db.add(db_alert)
                db.flush()
                db.refresh(db_alert)
                
                logger.warning(f"ALERT [{db_alert.severity.upper()}]: {db_alert.rule_name} from {db_alert.source_ip}")
                
                # Publish the alert back to the event bus for websocket delivery
                from app.models.alert import AlertResponse
                event_bus.publish("alert_created", AlertResponse.model_validate(db_alert).model_dump(mode="json"))