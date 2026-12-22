import os
import sys
import unittest

project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if project_root not in sys.path:
    sys.path.insert(0, project_root)

from agent import prompt
from agent import state
from agent import context
from agent.llm import LLM


class TestLLM(unittest.TestCase):

    def setUp(self):
        state.init(image="test.img", fs="FAT32")

    def test_prompt_templates_and_schema(self):
        self.assertTrue(len(prompt.SYSTEM) > 0)
        self.assertTrue(len(prompt.USER) > 0)
        self.assertTrue(len(prompt.COMPACT) > 0)
        self.assertIsInstance(prompt.SCHEMA, list)
        self.assertEqual(len(prompt.SCHEMA), 6)

        self.assertNotIn("(", prompt.SYSTEM)
        self.assertNotIn(")", prompt.SYSTEM)
        self.assertNotIn("(", prompt.USER)
        self.assertNotIn(")", prompt.USER)

    def test_state_lifecycle(self):
        self.assertEqual(len(state.history), 0)
        state.record(step=1, action="seam", detail={"cluster": 12}, result="accept", blocked=False)
        state.record(step=2, action="file_valid", detail={"chain": [12, 99]}, result="INVALID", blocked=True)
        self.assertEqual(len(state.history), 2)
        self.assertFalse(state.history[0]["blocked"])
        self.assertTrue(state.history[1]["blocked"])

        state.update("server.c", "done", chain=[12, 15, 18])
        self.assertIn("server.c", state.done)
        self.assertEqual(state.facts["server.c"], [12, 15, 18])

        state.token(120, 40)
        self.assertEqual(state.token_in, 120)
        self.assertEqual(state.token_out, 40)

    def test_context_management(self):
        msgs = context.build("recover file")
        self.assertEqual(len(msgs), 2)
        self.assertEqual(msgs[0]["role"], "system")
        self.assertEqual(msgs[1]["role"], "user")

        long_msgs = list(msgs)
        for i in range(10):
            long_msgs.append({"role": "assistant", "content": f"a{i}"})
            long_msgs.append({"role": "user", "content": f"u{i}"})
        slid = context.window(long_msgs, turns=3)
        self.assertEqual(slid[0]["role"], "system")
        self.assertEqual(len(slid), 7)

    def test_llm_initialization(self):
        bot = LLM(model="test-model")
        self.assertEqual(bot.model, "test-model")

        if not bot.client:
            msg, tin, tout = bot.call([{"role": "user", "content": "ping"}])
            self.assertTrue(msg.startswith("[!]"))
            self.assertEqual(tin, 0)
            self.assertEqual(tout, 0)

    def test_llm_native_tools_and_fallback(self):
        class DummyFn:
            def __init__(self, name, arguments):
                self.name = name
                self.arguments = arguments

        class DummyTC:
            def __init__(self, name, arguments):
                self.function = DummyFn(name, arguments)

        class DummyMsg:
            def __init__(self, content="", tool_calls=None):
                self.content = content
                self.tool_calls = tool_calls

        class DummyChoice:
            def __init__(self, message):
                self.message = message

        class DummyUsage:
            def __init__(self, pt, ct):
                self.prompt_tokens = pt
                self.completion_tokens = ct

        class DummyRes:
            def __init__(self, message, pt=10, ct=5):
                self.choices = [DummyChoice(message)]
                self.usage = DummyUsage(pt, ct)

        class DummyCompletions:
            def __init__(self, fail_on_tools=False):
                self.fail_on_tools = fail_on_tools
                self.seen_kwargs = []

            def create(self, **kwargs):
                self.seen_kwargs.append(kwargs)
                if self.fail_on_tools and "tools" in kwargs:
                    raise RuntimeError("400 Bad Request: tools schema not supported")
                if "tools" in kwargs:
                    return DummyRes(DummyMsg("checking chain", [DummyTC("file_valid", '{"chain": [2, 7, 8], "lang": "xlsx"}')]))
                return DummyRes(DummyMsg('{"thought": "fallback", "tool": "hex_search", "args": {"cluster": 2}}'))

        class DummyClient:
            def __init__(self, fail_on_tools=False):
                self.chat = type("Chat", (), {"completions": DummyCompletions(fail_on_tools)})()

        bot = LLM(model="test-model")
        bot.client = DummyClient(fail_on_tools=False)
        res, tin, tout = bot.call([{"role": "user", "content": "go"}], tools=prompt.SCHEMA)
        self.assertIsInstance(res, list)
        self.assertEqual(res[0]["function"]["name"], "file_valid")
        self.assertEqual(res[0]["thought"], "checking chain")
        self.assertEqual(tin, 10)
        self.assertEqual(tout, 5)

        bot_fb = LLM(model="test-model")
        bot_fb.client = DummyClient(fail_on_tools=True)
        res_fb, _, _ = bot_fb.call([{"role": "user", "content": "go"}], tools=prompt.SCHEMA)
        self.assertFalse(bot_fb.tool_mode)
        self.assertIsInstance(res_fb, str)
        self.assertIn("hex_search", res_fb)


if __name__ == "__main__":
    unittest.main(verbosity=2)
