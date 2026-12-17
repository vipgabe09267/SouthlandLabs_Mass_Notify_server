#!/usr/bin/python3
"""Public descriptions track real discovery and preserve legacy wire values."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    "openapi_source", ROOT / "tools/build_openapi.py"
)
generator = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generator)


class PublicApiSchemas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api, cls.notification = generator.description()

    def test_receiver_examples_follow_generated_descriptions(self):
        filename = "DESKTOP_APP_1.0.17-beta.md"
        guide = (ROOT / "docs" / filename).read_text()
        self.assertEqual(guide, (ROOT / "slsmassnotifyserver/docs" / filename).read_text())
        event, poll, chunk, response = [json.loads(section.split("```")[0])
                                      for section in guide.split("```json\n")[1:]]
        self.assertEqual(event["desktop_audio"]["mode"],"tones_tts")
        self.assertEqual(poll["live_paging"]["pages"][0]["page_id"],chunk["page_id"])
        self.assertIn(poll["live_paging"]["chunk_path"], self.api["paths"])
        import base64
        self.assertEqual(len(base64.b64decode(chunk["pcm_base64"],validate=True)),
                         chunk["next_offset"]-chunk["offset"])
        self.assertEqual(response["response"],"safe")

    def test_generated_copies_match_source_discovery(self):
        subprocess.run(
            [sys.executable, str(ROOT / "tools/build_openapi.py"), "--check"],
            check=True,
            timeout=20,
        )
        self.assertEqual(self.api["openapi"], "3.1.1")
        operations = [
            operation["operationId"]
            for path in self.api["paths"].values()
            for operation in path.values()
        ]
        self.assertEqual(len(operations), len(set(operations)))
        self.assertIn("/api/sipnotify/desktop/media", self.api["paths"])
        self.assertIn("/api/sipnotify/desktop/incident/respond", self.api["paths"])
        self.assertIn(
            "text/plain",
            self.api["paths"]["/api/sls-mass-notify/"]["get"]["responses"]["200"][
                "content"
            ],
        )

    def test_generated_release_metadata_follows_validated_documentation_state(self):
        record=json.loads((ROOT/'docs/release-status.json').read_text())
        version=self.api['info']['version']
        expected=(f"Unpublished {version} candidate. Available published release: {record['published_version']}. "
                  if record['candidate_status']=='unpublished' else f'Published {version} release. ')
        self.assertTrue(self.api['info']['description'].startswith(expected))
        self.assertEqual(generator.release_note(record,version),expected)
        candidate={'schema':1,'candidate_version':'0.1.9-beta','published_version':'0.1.8-beta',
                   'candidate_status':'unpublished','purpose':'Documentation fixture only.'}
        self.assertEqual(generator.release_note(candidate,'0.1.9-beta'),
                         'Unpublished 0.1.9-beta candidate. Available published release: 0.1.8-beta. ')
        published={**candidate,'published_version':'0.1.9-beta','candidate_status':'published'}
        self.assertEqual(generator.release_note(published,'0.1.9-beta'),'Published 0.1.9-beta release. ')
        for invalid in ({**candidate,'candidate_version':'0.0.1-beta'},
                        {**candidate,'candidate_status':'published'},
                        {**candidate,'candidate_status':'unknown'}):
            with self.subTest(record=invalid),self.assertRaises(ValueError):
                generator.release_note(invalid,'0.1.9-beta')

    def test_local_references_resolve_and_actions_have_scopes(self):
        def walk(value):
            if isinstance(value, dict):
                if "$ref" in value:
                    self.assertTrue(value["$ref"].startswith("#/"))
                    target = self.api
                    for part in value["$ref"][2:].split("/"):
                        target = target[part.replace("~1", "/").replace("~0", "~")]
                for child in value.values():
                    walk(child)
            elif isinstance(value, list):
                for child in value:
                    walk(child)

        walk(self.api)
        actions = {
            key: value
            for key, value in self.api["components"]["schemas"].items()
            if key.startswith("Action_")
        }
        self.assertGreater(len(actions), 10)
        for value in actions.values():
            self.assertIn("x-sls-scope", value)
            self.assertIn("x-sls-idempotency", value)
        self.assertEqual(
            actions["Action_send_announcement"]["properties"]["message"]["maxLength"],
            500,
        )

    def test_notification_schema_validates_legacy_and_current_fixtures(self):
        additional = os.environ.get("SLS_SCHEMA_PYTHON_PATH")
        if additional:
            sys.path.insert(0, additional)
        try:
            import jsonschema
        except ImportError:
            sys.path.append("/usr/lib/python3/dist-packages")
            try:
                import jsonschema
            except ImportError:
                if os.environ.get("SLS_SCHEMA_REQUIRED") == "1":
                    self.fail(
                        "Install python3-jsonschema for the required schema qualification."
                    )
                self.skipTest(
                    "Optional JSON Schema engine absent; structural/discovery checks still ran."
                )
        base = "/api/sipnotify/desktop"
        for route in ("", "/stream", "/page"):
            opts = self.api["paths"][base+route]["get"]["parameters"]
            header = next(item for item in opts if item["name"] == "X-SLS-Live-Paging")
            self.assertEqual(header["required"],route=="/page")
        schemas = self.api["components"]["schemas"]
        for name in ("DesktopLivePaging", "DesktopPageAudio"):
            jsonschema.Draft202012Validator.check_schema(schemas[name])
        audio = jsonschema.Draft202012Validator(schemas["DesktopPageAudio"])
        guide = (ROOT / "docs/DESKTOP_APP_1.0.17-beta.md").read_text()
        notification, snapshot, chunk, reply = [json.loads(section.split("```")[0])
                                               for section in guide.split("```json\n")[1:]]
        jsonschema.validate(snapshot["live_paging"], schemas["DesktopLivePaging"])
        jsonschema.validate(notification["desktop_audio"], self.notification["properties"]["desktop_audio"])
        endpoint = self.api["paths"][base+"/incident/respond"]["post"]["requestBody"]["content"]
        jsonschema.validate(reply, endpoint["application/json"]["schema"])
        audio.validate(chunk)
        for action in ("send_announcement","preview_announcement","rehearse_announcement"):
            request_schema = schemas["Action_"+action]
            options = request_schema["properties"]
            self.assertEqual(options["audio_mode"]["enum"],["none","tones","tts","tones_tts"])
            for unused in ("tts_audio","mass_notify"):
                self.assertNotIn(unused,options)
            delivery = jsonschema.Draft202012Validator(request_schema)
            sample_send = {"action":action, "desktop_clients":["desk"], "message":"Local sound", "audio_mode":"tones"}
            delivery.validate(sample_send)
            for bad in ({"audio_mode":"autoplay"}, {"options":{"audio_mode":"autoplay"}}, {"tts":"true"}):
                with self.assertRaises(jsonschema.ValidationError):
                    delivery.validate(dict(sample_send,**bad))
        sample = dict(ok=True,page_id="4"*32,offset=0,next_offset=2,
                      discontinuity=False,ended=True,pcm_base64="AAA=")
        audio.validate(sample)
        for bad in ({"page_id":"ABC"},{"offset":1},{"next_offset":-2},{"ended":1}):
            with self.assertRaises(jsonschema.ValidationError):
                audio.validate(dict(sample,**bad))
        jsonschema.Draft202012Validator.check_schema(self.notification)
        validator = jsonschema.Draft202012Validator(
            self.notification, format_checker=jsonschema.FormatChecker()
        )
        rehearsal = jsonschema.Draft202012Validator(
            self.api["components"]["schemas"]["Action_rehearse_announcement"]
        )
        request = {
            "action": "rehearse_announcement",
            "message": "Fixture",
            "simulation": {"default": "accepted", "channels": {"sms": "uncertain"}},
        }
        rehearsal.validate(request)
        for scenario in (
            {"default": "delivered"},
            {"channels": {"unknown": "accepted"}},
            {"channels": {"sms": "read"}},
        ):
            with self.assertRaises(jsonschema.ValidationError):
                rehearsal.validate(dict(request, simulation=scenario))
        sample = {
            "id": "fixture-1",
            "kind": "announcement",
            "created_at": "2026-10-23T12:00:00Z",
            "is_test": True,
            "image_url": "",
            "display_expires_at": "",
        }
        validator.validate(sample)
        sender_spec = importlib.util.spec_from_file_location(
            'schema_announcement_producer', ROOT / 'slsmassnotifyserver/bin/sls_mass_notify/sls_notify.py'
        )
        sender = importlib.util.module_from_spec(sender_spec)
        sender_spec.loader.exec_module(sender)
        for mode in ("none", "tones", "tts", "tones_tts"):
            with self.subTest(mode=mode):
                actual = sender.announcement_api_record(
                    "audio-mode", "Room 3", "", [], desktop_targets=["desk"], desktop_audio_mode=mode
                )
                actual["created_at"] = sample["created_at"]
                validator.validate(actual)
                audio = actual["desktop_audio"]
                for bad in ({"schema": 2}, {"tone": int(audio["tone"])}, {"tts": not audio["tts"]},
                            {"mode": "loud"}, {"speech_text": None},
                            {"speech_text": "" if audio["tts"] else "Unexpected"}):
                    with self.assertRaises(jsonschema.ValidationError):
                        validator.validate(dict(actual, desktop_audio={**audio, **bad}))
        for timeout in (0, 30):
            record = sender.announcement_api_record(
                'schema-real-producer-' + str(timeout), 'Actual zero-timeout producer fixture', '', [],
                desktop_targets=['fixture'], timeout_seconds=timeout, is_test=True,
            )
            # The journal assigns creation time once at publication.
            record['created_at'] = sample['created_at']
            validator.validate(record)
            if timeout == 0:
                self.assertIsNone(record['display_expires_at'])
        validator.validate(
            dict(
                sample,
                image_url="https://pbx.example.test:8443/api/sipnotify/desktop/media?event_id=fixture-1",
                image_authentication="desktop_basic",
                display_expires_at="2026-10-23T12:01:00-05:00",
            )
        )
        for changes in [
            {"is_test": "false"},
            {"created_at": "2026-10-23T12:00:00"},
            {"id": ""},
            {"image_url": "not a URI"},
        ]:
            with self.subTest(changes=changes), self.assertRaises(
                jsonschema.ValidationError
            ):
                validator.validate(dict(sample, **changes))


if __name__ == "__main__":
    unittest.main()
