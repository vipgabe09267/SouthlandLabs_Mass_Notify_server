#!/usr/bin/python3
"""Receive the synthetic caller's 8 kHz linear PCM on Asterisk's EAGI audio fd."""
import json
import math
import os
import select
import struct
import sys
import time


FRAME_BYTES = 320  # A 20 ms mono frame of signed, 16-bit PCM


def classify(frame):
    samples = struct.unpack('<160h', frame)
    power = sum(sample * sample for sample in samples)
    if power <= len(samples) * 500**2:
        return 'quiet'
    coefficient = 2 * math.cos(2 * math.pi * 880 / 8000)
    previous = before = 0
    for sample in samples:
        current = sample + coefficient * previous - before
        before, previous = previous, current
    tone_power = previous**2 + before**2 - coefficient * previous * before
    return 'cue' if 2 * tone_power >= .65 * len(samples) * power else 'other'


def receive_cue(fd, timeout):
    cutoff = time.monotonic() + timeout
    pending = bytearray()
    consecutive_cue = consecutive_quiet = total_cue = 0
    heard_cue = False
    while time.monotonic() < cutoff:
        available, _, _ = select.select([fd], [], [], max(0, cutoff - time.monotonic()))
        if not available:
            break
        chunk = os.read(fd, 32768)
        if not chunk:
            break
        pending.extend(chunk)
        while len(pending) >= FRAME_BYTES:
            kind = classify(pending[:FRAME_BYTES])
            del pending[:FRAME_BYTES]
            consecutive_cue = consecutive_cue + 1 if kind == 'cue' else 0
            total_cue += kind == 'cue'
            heard_cue = heard_cue or consecutive_cue >= 5
            consecutive_quiet = consecutive_quiet + 1 if heard_cue and kind == 'quiet' else 0
            if consecutive_quiet == 2:
                return {'outcome': 'cue_then_quiet', 'cue_frames': total_cue, 'quiet_frames': consecutive_quiet}
    return {'outcome': 'missing_audio_edge', 'cue_frames': total_cue, 'quiet_frames': consecutive_quiet}


if __name__ == '__main__':
    for line in sys.stdin.buffer:
        if not line.strip():
            break
    observation = receive_cue(3, 8)
    observation['at'] = time.time()
    with open(sys.argv[1], 'w', encoding='ascii') as record:
        json.dump(observation, record)
