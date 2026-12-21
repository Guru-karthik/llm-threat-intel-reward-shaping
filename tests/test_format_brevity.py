import pytest

from ctirl.rewards.brevity import reward_brevity
from ctirl.rewards.format import reward_format
from ctirl.utils.pins import MODEL_ID, MODEL_REVISION

# What TRL handed the reward function in the M1 smoke run (outputs/smoke/completion_samples.jsonl): a plain
# str, or one assistant message for chat prompts. Both start at "<think>\n" and carry no <|im_end|>.
REAL_HEAD = "<think>\nOkay, let's try to figure out the best ATT&CK technique that fits these incident notes."
GOOD = REAL_HEAD + "\n</think>\n\n<answer>T1059.001</answer>"


def chat(text: str) -> list[dict]:
    return [{"role": "assistant", "content": text}]


@pytest.mark.parametrize("wrap", [str, chat])
@pytest.mark.parametrize("completion,expected", [
    (GOOD, 0.5),
    (GOOD + "\n", 0.5),
    ("<think>a</think><answer>\nT1059\n</answer>", 0.5),
    (REAL_HEAD, -0.5),  # truncated at the length cap
    ("<answer>T1059</answer>", -0.5),  # no think block
    ("<think>a</think>T1059", -0.5),  # no answer tags
    ("<think>a</think> so <answer>T1059</answer>", -0.5),  # text between tags
    ("Sure. <think>a</think><answer>T1059</answer>", -0.5),
    ("<think>a</think><answer>T1059</answer> done", -0.5),
    ("<think>a</think>junk</think><answer>T1059</answer>", -0.5),
    ("<think>a</think><answer>T1059</answer><answer>T1003</answer>", -0.5),
    ("<think>a</think><answer>T1059</answer> or <answer>T1003</answer>", -0.5),
    ("<think>\n\n</think>\n\n<answer>T1059</answer>", -0.2),  # empty think
    ("<think>a</think><answer> </answer>", -0.2),
])
def test_format_thinking_on(wrap, completion, expected):
    assert reward_format(wrap(completion)) == expected


@pytest.mark.parametrize("wrap", [str, chat])
@pytest.mark.parametrize("completion,expected", [
    ("<answer>T1059</answer>", 0.5),
    ("<answer></answer>", -0.2),
    ("T1059", -0.5),
    ("<think>a</think><answer>T1059</answer>", -0.5),  # a second think block after the prefilled one
    ("because <answer>T1059</answer>", -0.5),
])
def test_format_thinking_off(wrap, completion, expected):
    assert reward_format(wrap(completion), thinking=False) == expected


def test_split_reasoning_is_refused_rather_than_misscored():
    with pytest.raises(TypeError):
        reward_format([{"role": "assistant", "reasoning_content": "a", "content": "<answer>T1059</answer>"}])


@pytest.fixture(scope="module")
def tokenizer():
    transformers = pytest.importorskip("transformers")
    try:
        return transformers.AutoTokenizer.from_pretrained(MODEL_ID, revision=MODEL_REVISION, local_files_only=True)
    except OSError:
        pytest.skip("pinned tokenizer not in the local cache")


@pytest.mark.parametrize("thinking,generated", [(True, GOOD), (False, "<answer>T1059.001</answer>")])
def test_format_on_text_decoded_as_trl_does(tokenizer, thinking, generated):
    prompt = tokenizer.apply_chat_template(
        [{"role": "user", "content": "q"}], tokenize=False, add_generation_prompt=True, enable_thinking=thinking
    )
    assert prompt.endswith("<|im_start|>assistant\n" + ("" if thinking else "<think>\n\n</think>\n\n"))
    ids = tokenizer.encode(generated + "<|im_end|>", add_special_tokens=False)
    decoded = tokenizer.batch_decode([ids], skip_special_tokens=True)[0]
    assert decoded == generated
    assert reward_format(decoded, thinking=thinking) == 0.5


def think(words: int) -> str:
    return "<think>" + " ".join(f"w{i}" for i in range(words)) + "</think><answer>T1059</answer>"


def test_brevity_length_is_monotone_and_bounded():
    scores = [reward_brevity(think(n)) for n in (1, 16, 750, 751, 900, 1250, 2000)]
    assert scores == sorted(scores, reverse=True)
    assert scores[:3] == [0.0, 0.0, 0.0]
    assert scores[3] == pytest.approx(-0.002)
    assert scores[-1] == -1.0


def test_brevity_repetition():
    loop = "<think>" + "the host ran powershell again " * 30 + "</think><answer>T1059</answer>"
    assert reward_brevity(loop) == pytest.approx(-0.8)
    assert reward_brevity(chat(loop)) == pytest.approx(-0.8)


def test_brevity_ignores_an_unclosed_think_block():
    # As specified in the plan. A truncated loop is penalised by the format reward only.
    assert reward_brevity("<think>" + "again and again and again " * 100) == 0.0
