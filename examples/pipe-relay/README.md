# pipe-relay

A `streaming-plugin` world example: a camera whose plugin feeds the
host's media pipeline itself, through a pipe
(`oxidhome_sdk::streaming::media`).

On start the plugin registers one camera with `video-stream` and
`audio-stream`. The host then calls its `setup-pipeline`, which answers
a `plugin-pipe` source with two tracks: H.264 video as
`elementary-stream` frames (track 0) and G.711 µ-law audio as RTP
packets (track 1). The pipeline is `on-demand`, or `always` when the
`always` config is set.

When the host says the source is wanted (`on-demand-change`: at once for
`always`, else when the first viewer comes), the plugin takes a pipe
writer per track and, on each 100 ms tick, writes the next video frame
of a bundled clip (looped) and 100 ms of audio in five 20 ms RTP
packets. Ten seconds after the last viewer left, the host says it no
longer is, and the plugin drops the writers. The host parses every
write as it comes, refusing a malformed one, and hands the access units
to viewers starting at a keyframe.

No camera is needed: the clip stands in for one. The same shape fits a
plugin relaying frames it gets from a cloud API or a proprietary
protocol.

## Build

From this directory:

```shell
cargo build --target wasm32-wasip2
```

The component is at `target/wasm32-wasip2/debug/pipe_relay.wasm`, which
the manifest's `[runtime] wasm` points at.

## The clip

`media/clip.h264` (2 s, 160x120 at 10 fps, an access unit delimiter
before each frame and an IDR every 10 frames) and `media/clip.ulaw`
(2 s of a 440 Hz tone at 8 kHz) are generated from FFmpeg's built-in
test sources, so they carry no third-party content. To regenerate them
(byte for byte with FFmpeg 9.1 and its libx264):

```shell
ffmpeg -f lavfi -i testsrc=size=160x120:rate=10:duration=2 \
  -c:v libx264 -profile:v baseline -preset veryfast -g 10 -keyint_min 10 \
  -sc_threshold 0 -bf 0 -x264-params aud=1:repeat-headers=1 -pix_fmt yuv420p \
  -bsf:v "h264_mp4toannexb,filter_units=remove_types=6" -f h264 media/clip.h264
ffmpeg -f lavfi -i sine=frequency=440:sample_rate=8000:duration=2 \
  -ac 1 -c:a pcm_mulaw -f mulaw media/clip.ulaw
```

The test host runs it and reads the stream back
(`crates/oxidhome-test-host/tests/media.rs`).
