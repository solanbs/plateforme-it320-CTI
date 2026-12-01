rule silex7_loaderx
{
    meta:
        description = "LoaderX de SILEX-7 : clé de registre version et nom de section en UTF-16"
        author = "Groupe2_IT320"
        falsepositives = ["Administrateurs légitimes utilisant vssadmin pour gérer les clichés instantanés."]
        date = "2026-11-10"
        reference = "IT320-TR-2026-03 - SILEX-7 (rapport fictif)"
        hash = "4a40e42c6e880884906a6629e9077950d0c76c31566c351b0ebe4ef177ef94b6"

    strings:
        $regkey = "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\SvcHostUpdater" ascii
        $version = "LoaderX v2.3 build 0417" ascii
        $pdb_path = "C:\\dev\\loaderx\\Release\\ldx.pdb" ascii
        $mutex = "Global\\SilexMutex_7A2F" ascii
        $ua_suffix = "SLX7/2.3" ascii
        $section_name = "SilexStage2Payload" wide

    condition:
        uint16(0) == 0x5A4D and 3 of them
}
