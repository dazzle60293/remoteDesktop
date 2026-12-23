use anyhow::Result;

use crate::protocol::{
    Decoder, Encoder, Input, MAX_EVENTS, MAX_TEXT, Monitor, Patch, check_layout, read_input,
    read_layout, read_text, write_input, write_layout, write_text,
};

const DISPLAYS: [Monitor; 2] = [
    Monitor {
        x: -385,
        y: -8,
        width: 385,
        height: 385,
    },
    Monitor {
        x: 0,
        y: 0,
        width: 11,
        height: 9,
    },
];

#[test]
fn layout_preserves_negative_origins_and_rejects_out_of_range_dimensions() -> Result<()> {
    let mut data = Vec::new();
    write_layout(&mut data, &DISPLAYS)?;
    assert_eq!(read_layout(&mut data.as_slice())?, DISPLAYS);
    assert!(read_layout(&mut &data[..data.len() - 1]).is_err());
    data[9..11].fill(0);
    assert!(read_layout(&mut data.as_slice()).is_err());
    assert!(check_layout(&[]).is_err());
    assert!(check_layout(&[DISPLAYS[1]; 13]).is_err());
    for display in [
        Monitor {
            x: i32::MIN,
            ..DISPLAYS[1]
        },
        Monitor {
            height: 8193,
            ..DISPLAYS[1]
        },
        Monitor {
            width: 6001,
            height: 6000,
            ..DISPLAYS[1]
        },
    ] {
        assert!(write_layout(&mut Vec::new(), &[display]).is_err());
    }
    Ok(())
}

#[test]
fn reads_consecutive_input_and_utf8_clipboard_messages() -> Result<()> {
    let mut events = vec![
        Input::Move { x: -385, y: -8 },
        Input::Button {
            button: 0,
            down: true,
        },
        Input::Move { x: 10, y: 8 },
        Input::Button {
            button: 0,
            down: false,
        },
        Input::Wheel { delta: -120 },
        Input::Key {
            vk: 0x41,
            down: true,
        },
    ];
    events.resize(MAX_EVENTS, Input::Release);
    let text = "한!".repeat(MAX_TEXT / 4);
    let mut data = Vec::new();
    write_input(&mut data, &events)?;
    write_text(&mut data, &text)?;
    write_input(&mut data, &[])?;
    write_text(&mut data, "")?;
    let mut stream = data.as_slice();
    assert_eq!(read_input(&mut stream, &DISPLAYS)?, events);
    assert_eq!(read_text(&mut stream)?, text);
    assert!(read_input(&mut stream, &DISPLAYS)?.is_empty());
    assert!(read_text(&mut stream)?.is_empty());
    assert!(stream.is_empty());
    Ok(())
}

#[test]
fn rejects_invalid_utf8_nul_oversized_and_truncated_clipboard_payloads() {
    let large = "a".repeat(MAX_TEXT + 1);
    for text in ["a\0b", &large] {
        assert!(write_text(&mut Vec::new(), text).is_err());
    }
    for payload in [large.as_bytes(), b"a\0b", &[0xff]] {
        let mut data = (payload.len() as u16).to_le_bytes().to_vec();
        data.extend_from_slice(payload);
        assert!(read_text(&mut data.as_slice()).is_err());
    }
    assert!(read_text(&mut &[2, 0, b'a'][..]).is_err());
}

#[test]
fn rejects_input_in_display_gaps_and_invalid_wire_values() -> Result<()> {
    for event in [
        Input::Move { x: 0, y: -1 },
        Input::Move { x: 11, y: 0 },
        Input::Move { x: -385, y: 377 },
        Input::Button {
            button: 3,
            down: true,
        },
        Input::Wheel { delta: i32::MIN },
        Input::Key {
            vk: 0xe7,
            down: true,
        },
    ] {
        let mut data = Vec::new();
        write_input(&mut data, &[event])?;
        assert!(
            read_input(&mut data.as_slice(), &DISPLAYS).is_err(),
            "{event:?}"
        );
    }
    assert!(read_input(&mut &[1, 0, 1, 0, 2][..], &DISPLAYS).is_err());
    assert!(read_input(&mut &[1, 0, 255][..], &DISPLAYS).is_err());
    assert!(write_input(&mut Vec::new(), &[Input::Release; MAX_EVENTS + 1]).is_err());
    let mut oversized = ((MAX_EVENTS + 1) as u16).to_le_bytes().to_vec();
    oversized.resize(MAX_EVENTS + 3, 4);
    assert!(read_input(&mut oversized.as_slice(), &DISPLAYS).is_err());
    Ok(())
}

fn patches(decoder: &mut Decoder, stream: &mut &[u8]) -> Result<Vec<Patch>> {
    let mut result = Vec::new();
    decoder.frame(stream, |p| {
        result.push(p);
        Ok(())
    })?;
    Ok(result)
}

#[test]
fn sends_only_changed_tiles_including_one_pixel_edges_across_displays() -> Result<()> {
    let mut encoder = Encoder::new(&DISPLAYS);
    let mut data = Vec::new();
    for value in [30, 30, 190] {
        encoder.frame(&mut data, &DISPLAYS, |m| {
            let mut rgb = vec![30; (m.width * m.height * 3) as usize];
            if *m == DISPLAYS[0] {
                rgb.last_chunk_mut::<3>().unwrap().fill(value);
            } else {
                for pixel in rgb.as_chunks_mut::<3>().0 {
                    pixel[0] = value;
                }
            }
            Ok(rgb)
        })?;
    }
    let mut decoder = Decoder::new(&DISPLAYS);
    let mut stream = data.as_slice();
    let keyframe = patches(&mut decoder, &mut stream)?;
    let bounds = |p: &Patch| (p.monitor, p.position, p.image.size);
    assert_eq!(
        keyframe.iter().map(bounds).collect::<Vec<_>>(),
        [
            (0, [0, 0], [384, 384]),
            (0, [384, 0], [1, 384]),
            (0, [0, 384], [384, 1]),
            (0, [384, 384], [1, 1]),
            (1, [0, 0], [11, 9]),
        ]
    );
    assert!(patches(&mut decoder, &mut stream)?.is_empty());
    let delta = patches(&mut decoder, &mut stream)?;
    assert_eq!(
        delta.iter().map(bounds).collect::<Vec<_>>(),
        [(0, [384, 384], [1, 1]), (1, [0, 0], [11, 9])]
    );
    for patch in delta {
        assert!(patch.image.pixels.iter().all(|p| p.r().abs_diff(190) < 3));
        let expected = if patch.monitor == 0 { 190 } else { 30 };
        assert!(
            patch
                .image
                .pixels
                .iter()
                .all(|p| { p.g().abs_diff(expected) < 3 && p.b().abs_diff(expected) < 3 })
        );
    }
    assert!(stream.is_empty());
    Ok(())
}

#[test]
fn rejects_wrong_dimensions_duplicate_tiles_and_incomplete_keyframes() -> Result<()> {
    let display = [DISPLAYS[1]];
    let mut data = Vec::new();
    Encoder::new(&display).frame(&mut data, &display, |m| {
        Ok(vec![90; (m.width * m.height * 3) as usize])
    })?;
    let wrong_size = [Monitor {
        width: 12,
        ..display[0]
    }];
    assert!(patches(&mut Decoder::new(&wrong_size), &mut data.as_slice()).is_err());
    let two = [
        display[0],
        Monitor {
            x: 11,
            ..display[0]
        },
    ];
    assert!(patches(&mut Decoder::new(&two), &mut data.as_slice()).is_err());
    let duplicate = [&data[..data.len() - 2], data.as_slice()].concat();
    assert!(patches(&mut Decoder::new(&display), &mut duplicate.as_slice()).is_err());
    let mut decoder = Decoder::new(&display);
    patches(&mut decoder, &mut data.as_slice())?;
    data[0] = 1;
    assert!(patches(&mut decoder, &mut data.as_slice()).is_err());
    Ok(())
}

#[test]
fn rejects_short_capture_corrupt_jpeg_and_oversized_tile() {
    let display = [DISPLAYS[1]];
    assert!(
        Encoder::new(&display)
            .frame(&mut Vec::new(), &display, |_| Ok(vec![0; 8]))
            .is_err()
    );
    for size in [0_u32, (1 << 20) + 1] {
        let header = [0, 0];
        let data = [header.as_slice(), &size.to_le_bytes(), &[42]].concat();
        let mut stream = data.as_slice();
        let status = Decoder::new(&display).frame(&mut stream, |_| panic!("Unexpected tile"));
        assert!(
            status
                .unwrap_err()
                .to_string()
                .contains("Invalid JPEG size")
        );
        assert_eq!(stream, [42]);
    }
    let mut corrupt = &[0, 0, 3, 0, 0, 0, 0, 1, 2, 255, 255][..];
    assert!(patches(&mut Decoder::new(&display), &mut corrupt).is_err());
}
