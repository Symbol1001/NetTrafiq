fn main() {
    println!("cargo:rerun-if-changed=icons/icon.ico");
    #[cfg(target_os = "windows")]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("icons/icon.ico");
        res.set("ProductName", "NetTrafiq");
        res.set(
            "FileDescription",
            "NetTrafiq — Real-Time Network Visibility & Control",
        );
        res.set("LegalCopyright", "NetTrafiq");
        let _ = res.compile();
    }
}
