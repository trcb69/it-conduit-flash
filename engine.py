"""conduit-engine.exe  -  console helper the app runs in the background (no window shown).

    conduit-engine edl    <edl args>       bkerler/edl          (Qualcomm EDL / Firehose)
    conduit-engine mtk    <mtk args>       bkerler/mtkclient    (MediaTek BROM / DA)
    conduit-engine ofpqc  <file.ofp> <out> bkerler/oppo_decrypt (Qualcomm OFP)
    conduit-engine ofpmtk <file.ofp> <out> bkerler/oppo_decrypt (MediaTek OFP)

Every engine runs inside this one exe, so the shop PC needs no Python and no pip installs.
"""
import sys


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    name, rest = sys.argv[1], sys.argv[2:]
    if name == "edl":
        sys.argv = ["edl"] + rest
        from edlclient.edl import run
        return run()
    if name == "mtk":
        sys.argv = ["mtk"] + rest
        import mtk_cli  # mtkclient's mtk.py, copied in at build time
        return mtk_cli.main()
    if name == "ofpqc":
        sys.argv = ["ofp_qc_decrypt.py"] + rest
        import ofp_qc_decrypt
        return ofp_qc_decrypt.main()
    if name == "ofpmtk":
        import ofp_mtk_decrypt
        return ofp_mtk_decrypt.main(rest[0], rest[1])
    print(f"unknown engine {name}")
    return 2


if __name__ == "__main__":
    sys.exit(main() or 0)
