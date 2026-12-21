"""Print the exact prompt strings the pinned checkpoint's chat template produces."""

from transformers import AutoTokenizer

from ctirl.utils.pins import MODEL_ID, MODEL_REVISION

MESSAGES = [{"role": "user", "content": "Map this behaviour to an ATT&CK technique."}]


def main() -> None:
    tok = AutoTokenizer.from_pretrained(MODEL_ID, revision=MODEL_REVISION)
    print(f"{MODEL_ID}@{MODEL_REVISION}")
    print(f"eos={tok.eos_token!r} ({tok.eos_token_id}) pad={tok.pad_token!r} ({tok.pad_token_id})")
    for thinking in (True, False):
        text = tok.apply_chat_template(
            MESSAGES, tokenize=False, add_generation_prompt=True, enable_thinking=thinking
        )
        print(f"enable_thinking={thinking}: {text!r}")
    for t in ("<think>", "</think>", "<answer>", "</answer>", "<|im_end|>"):
        ids = tok.encode(t, add_special_tokens=False)
        special = len(ids) == 1 and ids[0] in tok.all_special_ids
        print(f"{t!r}: ids={ids} special={special}")


if __name__ == "__main__":
    main()
