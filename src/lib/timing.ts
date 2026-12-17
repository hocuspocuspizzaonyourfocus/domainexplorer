// Playback timing shared by the packet animation and the PLAY loop, at 1x speed.
// Both are divided by the speed setting, so a flight always finishes before the next packet starts.
export const FLIGHT_MS = 2400; // one frame travelling host -> switch -> host
export const DWELL_MS = 1600;  // time on the arrived packet (callout) before the next one
