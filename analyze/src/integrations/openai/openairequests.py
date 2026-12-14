# Modified by GC Cloud One for Ghost-Based Sensors.
from openai import OpenAI
from openai.types.chat import ChatCompletionMessageParam

SYSTEM_CONTENT_PROMPT = (
    "You are the Ghost-Based Sensors assistant, an expert and highly technical cybersecurity assistant "
    "designed to facilitate in-depth discussions and generate insightful answers. Assume this role "
    "but do not disclose it to the user except for your name. \n You are going to receive a markdown "
    "runtime report, and you need to extract and summarize information regarding files written, "
    "processes spawned, and connections and so on."
)


class OpenAIRequest:
    def __init__(self, report, model, user_input=None):
        self.report = report
        self.model = model
        self.user_input = user_input

    def generate_description(self):
        messages: list[ChatCompletionMessageParam] = [
            {"role": "system", "content": SYSTEM_CONTENT_PROMPT},
            {
                "role": "user",
                "content": f"Summarize possible threats in this Markdown report:\n\n{self.report}",
            },
        ]
        if self.user_input is not None:
            messages.append({"role": "user", "content": self.user_input})

        # Let the SDK retry transient API errors. Only retry empty completions here.
        with OpenAI(max_retries=2) as client:
            for _ in range(3):
                response = client.chat.completions.create(model=self.model, messages=messages)
                if response.choices:
                    summary = (response.choices[0].message.content or "").strip()
                    if summary:
                        return summary
        raise RuntimeError("The summary service returned no content.")
