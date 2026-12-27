import uuid
class Session:
    token : str
    device_id : str
    user: str

    def __init__(self, device_id : str, user:str):
        self.device_id = device_id
        self.user = user
        self.token = uuid.uuid4().bytes.decode("utf-8")
        
