import uuid
class User:
    id : str
    username : str
    password : str
    is_authorised : bool
    is_admin: bool

    def __init__(self, username, password):
       self.id = uuid.uuid4().bytes.decode("utf-8")
       self.username = username
       self.password = password
       self.is_authorised = False
       self.is_admin = False
