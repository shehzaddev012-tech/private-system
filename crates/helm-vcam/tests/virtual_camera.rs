//! End-to-end check of the Helm virtual camera on this machine:
//!
//! 1. `VirtualCamera::start` registers the media source (per user, no admin) and creates the camera.
//! 2. A *separate process* (this test binary re-run as `consumer_child`) finds the camera with
//!    `MFEnumDeviceSources(MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID)`, opens it with an
//!    `IMFSourceReader` (via `helm_camera::CameraCapture`) and reads frames — exactly what a meeting
//!    app does through the Frame Server.
//! 3. The consumer must first see the "waiting for camera" placeholder, then, after the parent starts
//!    pushing a colour-bar test pattern, the pattern itself.
//! 4. The camera and the per-user registration are removed at the end.

#![cfg(windows)]

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use helm_camera::frame::{matches_test_pattern, test_pattern};
use helm_camera::{
    registration, CameraCapture, CaptureOptions, VirtualCamera, VirtualCameraOptions,
};

const CHILD_ENV: &str = "HELM_VCAM_CONSUMER_CAMERA";
const READY_ENV: &str = "HELM_VCAM_CONSUMER_READY_FILE";

fn dll_path() -> PathBuf {
    // The cdylib lands in target/<profile>/; the test binary lives somewhere below the target dir
    // (target/<profile>/deps or, with newer cargo layouts, target/<profile>/build/...).
    let exe = std::env::current_exe().unwrap();
    exe.ancestors()
        .skip(1)
        .flat_map(|a| {
            [
                a.join("helm_vcam.dll"),
                a.join("debug").join("helm_vcam.dll"),
            ]
        })
        .find(|p| p.is_file())
        .expect("helm_vcam.dll was not built (run `cargo test -p helm-vcam`)")
}

fn is_placeholder(bgra: &[u8], width: u32) -> bool {
    // Top-left area of the placeholder is the dark grey background (B=40, G=36, R=32).
    let i = (5 * width as usize + 5) * 4;
    [40u8, 36, 32]
        .iter()
        .zip(&bgra[i..i + 3])
        .all(|(e, a)| e.abs_diff(*a) <= 14)
}

#[test]
fn virtual_camera_end_to_end() {
    if !helm_camera::vcam::is_supported() {
        eprintln!("SKIPPED: MFCreateVirtualCamera is not supported on this Windows build");
        return;
    }
    let name = format!("Helm Camera Test {}", std::process::id());
    let camera = VirtualCamera::start_with(VirtualCameraOptions {
        friendly_name: name.clone(),
        dll_path: Some(dll_path()),
    });
    let camera = match camera {
        Ok(c) => c,
        Err(e) => {
            let _ = registration::unregister_current_user();
            panic!(
                "VirtualCamera::start failed: {e} (hresult {:?})",
                e.hresult().map(|h| format!("0x{:08X}", h as u32))
            );
        }
    };
    eprintln!("camera started, registration: {:?}", camera.registration());

    let ready_file = std::env::temp_dir().join(format!("helm-vcam-ready-{}", std::process::id()));
    let _ = std::fs::remove_file(&ready_file);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "consumer_child",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_ENV, &name)
        .env(READY_ENV, &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn consumer process");

    // Push nothing until the consumer has seen its first frame (the placeholder), then push the
    // test pattern at 15 fps until the consumer exits.
    let stop = Arc::new(AtomicBool::new(false));
    let (done_tx, done_rx) = mpsc::channel();
    let pusher = {
        let stop = stop.clone();
        let ready_file = ready_file.clone();
        std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(60);
            while !ready_file.exists() && Instant::now() < deadline && !stop.load(Ordering::Relaxed)
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            let pattern = test_pattern(640, 360);
            let mut pushed = 0u32;
            while !stop.load(Ordering::Relaxed) {
                if camera.push_frame(640, 360, &pattern) {
                    pushed += 1;
                }
                std::thread::sleep(Duration::from_millis(66));
            }
            let _ = done_tx.send(pushed);
            camera // dropped by the caller after the child finished
        })
    };

    let mut stdout = String::new();
    let mut stderr = String::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    stop.store(true, Ordering::Relaxed);
    let pushed = done_rx.recv_timeout(Duration::from_secs(5)).unwrap_or(0);
    let camera = pusher.join().unwrap();
    drop(camera);
    let _ = std::fs::remove_file(&ready_file);
    let cleanup = registration::unregister_current_user();

    eprintln!("---- consumer stdout ----\n{stdout}\n---- consumer stderr ----\n{stderr}");
    eprintln!("frames pushed by the host side: {pushed}");
    assert!(cleanup.is_ok(), "cleanup failed: {cleanup:?}");
    assert!(
        registration::user_registration().is_none(),
        "HKCU registration left behind"
    );
    assert!(status.success(), "consumer process failed ({status})");
    assert!(
        stdout.contains("RESULT placeholder=true pattern=true"),
        "consumer did not see both images"
    );
}

/// Runs only as the child process of `virtual_camera_end_to_end`.
#[test]
#[ignore]
fn consumer_child() {
    let Ok(name) = std::env::var(CHILD_ENV) else {
        return;
    };
    let ready_file = PathBuf::from(std::env::var(READY_ENV).unwrap());
    let cameras = helm_camera::list_cameras().expect("enumerate cameras");
    println!("cameras seen by consumer: {cameras:?}");
    let found = cameras
        .iter()
        .find(|c| c.name.contains(&name))
        .expect("virtual camera is enumerable");
    println!("opening {:?}", found.name);

    let (tx, rx) = mpsc::channel();
    let capture = CameraCapture::start_with(
        CaptureOptions {
            device: Some(found.id.clone()),
            width: 640,
            height: 360,
            max_fps: 30,
        },
        move |frame| {
            let _ = tx.send(frame);
        },
    )
    .expect("open the virtual camera with IMFSourceReader");
    println!(
        "capturing {}x{}",
        capture.frame_size().0,
        capture.frame_size().1
    );

    let (mut placeholder, mut pattern, mut frames) = (false, false, 0u32);
    let deadline = Instant::now() + Duration::from_secs(45);
    while Instant::now() < deadline && !(placeholder && pattern) {
        let Ok(frame) = rx.recv_timeout(Duration::from_secs(5)) else {
            continue;
        };
        frames += 1;
        if frames == 1 {
            std::fs::write(&ready_file, b"ready").unwrap();
        }
        if !pattern && is_placeholder(&frame.data, frame.width) {
            placeholder = true;
        }
        if matches_test_pattern(&frame.data, frame.width, frame.height, 24) {
            pattern = true;
            let i =
                (frame.height as usize / 2 * frame.width as usize + frame.width as usize / 8) * 4;
            println!(
                "pattern frame #{frames} {}x{} at {:?}, red bar pixel BGRA={:?}",
                frame.width,
                frame.height,
                frame.timestamp,
                &frame.data[i..i + 4]
            );
        }
    }
    drop(capture);
    println!("frames received: {frames}");
    println!("RESULT placeholder={placeholder} pattern={pattern}");
    assert!(placeholder && pattern);
}
