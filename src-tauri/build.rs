fn main() {
    // 默认用 generate_context! 时，图标是随 crate 编译被内嵌的；
    // 不声明这几条，换图标后 cargo 认为 crate 没变，不会重编，标题栏会一直停在旧图标。
    for icon in [
        "icons/icon.ico",
        "icons/icon.png",
        "icons/32x32.png",
        "icons/128x128.png",
        "icons/128x128@2x.png",
    ] {
        println!("cargo:rerun-if-changed={icon}");
    }
    tauri_build::build()
}
