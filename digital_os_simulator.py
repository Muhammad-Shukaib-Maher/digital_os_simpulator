import math
import time
from collections import deque

# CONSTANTS & CONFIGURATION SYSTEM
MAX_MEMORY_MB = 512
PAGE_SIZE_KB = 4
TOTAL_FRAMES = (MAX_MEMORY_MB * 1024) // PAGE_SIZE_KB 
MAX_USERS = 50

# SYSTEM LOGGER MODULE
class SystemLogger:
    def __init__(self, log_file="os_simulator.log"):
        self.log_file = log_file
        with open(self.log_file, "w") as f:
            f.write(f"=== KERNEL SUBSYSTEM INITIALIZED AT {time.strftime('%Y-%m-%d %H:%M:%S')} ===\n")

    def log(self, category, message, is_violation=False):
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        prefix = "[SECURITY VIOLATION]" if is_violation else f"[{category}]"
        log_entry = f"{timestamp} {prefix} {message}\n"
        
        with open(self.log_file, "a") as f:
            f.write(log_entry)
        
        if is_violation:
            print(f"\033[91m{log_entry.strip()}\033[0m")
        else:
            print(log_entry.strip())

logger = SystemLogger()

# SECURITY MODULE: ROLE-BASED ACCESS CONTROL (RBAC)
class SecurityManager:
    ROLES = {
        "Admin": {"read", "write", "delete", "manage"},
        "Student": {"read", "write"},
        "Guest": {"read"}
    }

    def __init__(self):
        # Initial environment core users
        self.users = {"admin": "Admin", "student1": "Student", "guest1": "Guest"}
        self.current_user = "guest1"
        self.current_role = "Guest"

    def register_user(self, username, role):
        if len(self.users) >= MAX_USERS:
            logger.log("SECURITY", f"Registration Failed: Maximum limit of {MAX_USERS} users reached.", is_violation=True)
            return False
        if role not in self.ROLES:
            print(f"Invalid Role: Choice must be among {list(self.ROLES.keys())}")
            return False
        self.users[username] = role
        logger.log("SECURITY", f"Account '{username}' successfully registered with clearance profile '{role}'.")
        return True

    def login(self, username):
        if username in self.users:
            self.current_user = username
            self.current_role = self.users[username]
            logger.log("SECURITY", f"User '{username}' logged in successfully as '{self.current_role}'.")
            return True
        else:
            logger.log("SECURITY", f"Failed authentication attempt for unknown user: '{username}'.", is_violation=True)
            return False

    def authorize(self, action):
        allowed_actions = self.ROLES.get(self.current_role, set())
        if action in allowed_actions:
            return True
        else:
            logger.log("SECURITY", f"Unauthorized Action Denied: User '{self.current_user}' ({self.current_role}) attempted '{action}'.", is_violation=True) # 
            return False

security_mgr = SecurityManager()

# MEMORY MANAGEMENT MODULE (PAGING & LRU CACHE SWAPPING)
class MemoryManager:
    def __init__(self, total_frames=5): 
        # Scaled total_frames for testing/demo clarity, while structural constraints handle full sizes
        self.total_frames = total_frames
        self.page_table = {}
        self.frame_usage = [None] * total_frames  
        self.lru_queue = deque() 
        self.page_faults = 0
        self.total_accesses = 0
        self.history_log = []

    def access_page(self, page_id):
        self.total_accesses += 1
        
        if page_id in self.page_table:
            # Cache Page Hit Scenario
            self.lru_queue.remove(page_id)
            self.lru_queue.append(page_id)
            logger.log("MEMORY", f"Page Hit: Virtual Page {page_id} successfully mapped from Frame {self.page_table[page_id]}.")
        else:
            # Cache Page Fault Scenario
            self.page_faults += 1
            logger.log("MEMORY", f"Page Fault! Virtual Page {page_id} is missing from physical memory pool.", is_violation=False) # [cite: 59]
            self._handle_page_fault(page_id)
        
        # Capture metrics snapshot over linear timeline
        utilization = (len(self.page_table) / self.total_frames) * 100
        self.history_log.append(utilization)

    def _handle_page_fault(self, page_id):
        # Step A: Look for unallocated empty physical frame space
        free_frame = -1
        for i, frame in enumerate(self.frame_usage):
            if frame is None:
                free_frame = i
                break

        # Step B: If frame space exists, directly populate
        if free_frame != -1:
            self.page_table[page_id] = free_frame
            self.frame_usage[free_frame] = page_id
            self.lru_queue.append(page_id)
            logger.log("MEMORY", f"Allocating Frame {free_frame} to manage Virtual Page {page_id}.")
        else:
            # Step C: Eviction routine required via Temporal Locality (LRU) 
            evicted_page = self.lru_queue.popleft()
            evicted_frame = self.page_table[evicted_page]
            
            del self.page_table[evicted_page]
            
            # Map new incoming index into structural frame reference
            self.page_table[page_id] = evicted_frame
            self.frame_usage[evicted_frame] = page_id
            self.lru_queue.append(page_id)
            
            logger.log("MEMORY", f"LRU Eviction Frame Event: Evicted Page {evicted_page} from Frame {evicted_frame} to swap in Page {page_id} from disk storage pool.") # [cite: 60, 100]

    def print_performance_metrics(self):
        fault_freq = (self.page_faults / self.total_accesses) * 100 if self.total_accesses > 0 else 0
        avg_utilization = sum(self.history_log) / len(self.history_log) if self.history_log else 0
        
        print("\n" + "="*45)
        print("        CORE SUBSYSTEM TELEMETRY REPORT       ")
        print("="*45)
        print(f" Total Virtual Memory Access Requests : {self.total_accesses}")
        print(f" Logged Core System Page Faults       : {self.page_faults}")
        print(f" Dynamic Page Fault Frequency Ratio   : {fault_freq:.2f}%")
        print(f" Current Live Physical Frame Load     : {len(self.page_table)} / {self.total_frames} frames")
        print(f" Mean Memory Utilization Over Time    : {avg_utilization:.2f}%")
        print("="*45 + "\n")

mem_mgr = MemoryManager(total_frames=4)

# HIERARCHICAL FILE SYSTEM MODULE (INDEXED NODE DATA ALLOCATION)
class FileNode:
    def __init__(self, name, is_directory=False):
        self.name = name
        self.is_directory = is_directory
        self.children = {} if is_directory else None
        self.index_block = [] if not is_directory else None
        self.content = "" if not is_directory else None

class HierarchicalFileSystem:
    def __init__(self):
        self.root = FileNode("/", is_directory=True)
        self.current_directory = self.root
        self.current_path = ["/"]
        self.disk_blocks_pool = list(range(5000, 10000)) 

    def create_file(self, name):
        if not security_mgr.authorize("write"): return
        if name in self.current_directory.children:
            logger.log("FILE_SYS", f"Aborted: Object named '{name}' already mapped inside directory.")
            return

        new_file = FileNode(name, is_directory=False)
        if self.disk_blocks_pool:
            initial_idx_block = self.disk_blocks_pool.pop(0)
            new_file.index_block.append(initial_idx_block)
            
        self.current_directory.children[name] = new_file
        logger.log("FILE_SYS", f"File '{name}' created via Indexed Allocation Map. Block Index assigned: {new_file.index_block[0]}") # [cite: 12]

    def create_directory(self, name):
        if not security_mgr.authorize("write"): return
        if name in self.current_directory.children:
            logger.log("FILE_SYS", f"Aborted: Directory folder path '{name}' already exists.")
            return

        new_dir = FileNode(name, is_directory=True)
        self.current_directory.children[name] = new_dir
        logger.log("FILE_SYS", f"Directory node '{name}' generated recursively inside tree structure.") # [cite: 11]

    def write_file(self, name, data):
        if not security_mgr.authorize("write"): return
        if name not in self.current_directory.children or self.current_directory.children[name].is_directory:
            logger.log("FILE_SYS", f"Write IO Error: Target file frame '{name}' cannot be resolved.")
            return

        file_node = self.current_directory.children[name]
        file_node.content = data
        
        needed_blocks = math.ceil(len(data) / 8) + 1
        while len(file_node.index_block) < needed_blocks and self.disk_blocks_pool:
            file_node.index_block.append(self.disk_blocks_pool.pop(0))

        logger.log("FILE_SYS", f"Data stream safely synchronized to disk payload blocks: {file_node.index_block}") # [cite: 63, 94]

    def read_file(self, name):
        if not security_mgr.authorize("read"): return
        if name not in self.current_directory.children or self.current_directory.children[name].is_directory:
            logger.log("FILE_SYS", f"Read IO Error: Target '{name}' not found.")
            return

        file_node = self.current_directory.children[name]
        logger.log("FILE_SYS", f"Initiating hardware reading sequence for '{name}' via Index Allocation Nodes: {file_node.index_block}")
        
        # ARCHITECTURAL GAP BOUNDARY FIX: Directly bind file reading blocks into page requests
        for block_id in file_node.index_block:
            mem_mgr.access_page(block_id)

        print(f"\n[STREAM DATA OUT] -> {file_node.content}\n")

    def delete_item(self, name):
        if not security_mgr.authorize("delete"): return # 
        if name not in self.current_directory.children:
            logger.log("FILE_SYS", f"Deletion Request Aborted: Element '{name}' doesn't exist.")
            return

        target_node = self.current_directory.children[name]
        if not target_node.is_directory:
            self.disk_blocks_pool.extend(target_node.index_block)
        
        del self.current_directory.children[name]
        logger.log("FILE_SYS", f"Successfully cleared reference file item '{name}' and freed sectors indexes.")

    def list_directory(self):
        if not security_mgr.authorize("read"): return
        print(f"\nDirectory Tree View Mapping: {'/'.join(self.current_path)}")
        if not self.current_directory.children:
            print("  [Empty Structure Node]")
        for name, node in self.current_directory.children.items():
            descriptor = "<DIR>" if node.is_directory else "FILE"
            print(f"  {descriptor}\t{name}")
        print()

    def change_directory(self, name):
        if not security_mgr.authorize("read"): return
        if name == "..":
            if len(self.current_path) > 1:
                self.current_path.pop()
                self.current_directory = self.root
                for path in self.current_path[1:]:
                    self.current_directory = self.current_directory.children[path]
            return

        if name in self.current_directory.children and self.current_directory.children[name].is_directory:
            self.current_directory = self.current_directory.children[name]
            self.current_path.append(name)
        else:
            logger.log("FILE_SYS", f"Path change failed: Node directory folder '{name}' not resolved.")

fs = HierarchicalFileSystem()

# DISK SCHEDULING MODULE: SHORTEST SEEK TIME FIRST (SSTF)
class DiskScheduler:
    def __init__(self, initial_head=100):
        self.head_position = initial_head

    def execute_sstf(self, request_queue):
        if not request_queue:
            logger.log("DISK_IO", "Empty I/O execution track sequence queue skipped.")
            return []
        
        logger.log("DISK_IO", f"SSTF scheduler optimization routine initiated from cylinder: {self.head_position}") # 
        queue = request_queue.copy()
        execution_sequence = []
        total_seek_distance = 0
        current_head = self.head_position

        while queue:
            # Absolute delta minimize heuristic selector engine loop
            closest_track = min(queue, key=lambda x: abs(x - current_head))
            distance = abs(closest_track - current_head)
            total_seek_distance += distance
            
            execution_sequence.append(closest_track)
            queue.remove(closest_track)
            current_head = closest_track

        self.head_position = current_head
        logger.log("DISK_IO", f"Optimized execution sequence trace map resolved to: {execution_sequence}")
        logger.log("DISK_IO", f"Performance Matrix Result: {total_seek_distance} mechanical tracks traversed.")
        return execution_sequence

disk_scheduler = DiskScheduler(initial_head=75)

# CENTRALIZED OPERATING SYSTEM CORE CLI SHELL ENGINE
def main():
    print("="*70)
    print("      DIGITAL LAB OPERATING SYSTEM SIMULATOR CORE INTERFACE CLUSTER     ")
    print("="*70)
    print("Default profiles: admin (Admin) | student1 (Student) | guest1 (Guest)")
    print("Type 'help' to review structural instruction parameters mapping charts.\n")
    
    while True:
        working_path = "/".join(fs.current_path)
        try:
            cmd_input = input(f"[{security_mgr.current_user}@{working_path}]$ ").strip().split()
            if not cmd_input: continue
            
            primary_instruction = cmd_input[0].lower()
            
            if primary_instruction == "exit":
                print("Stopping simulated kernel clusters safely. Session disconnected.")
                break

            elif primary_instruction == "login":
                if len(cmd_input) < 2: print("Syntax Requirement: login <username>")
                else: security_mgr.login(cmd_input[1])

            elif primary_instruction == "register":
                if len(cmd_input) < 3: print("Syntax Requirement: register <username> <Admin/Student/Guest>")
                else: security_mgr.register_user(cmd_input[1], cmd_input[2])

            elif primary_instruction == "ls":
                fs.list_directory()

            elif primary_instruction == "mkdir":
                if len(cmd_input) < 2: print("Syntax Requirement: mkdir <directory_name>")
                else: fs.create_directory(cmd_input[1])

            elif primary_instruction == "touch":
                if len(cmd_input) < 2: print("Syntax Requirement: touch <file_name>")
                else: fs.create_file(cmd_input[1])

            elif primary_instruction == "write":
                if len(cmd_input) < 3: print("Syntax Requirement: write <file_name> <content_text_payload>")
                else:
                    payload = " ".join(cmd_input[2:])
                    fs.write_file(cmd_input[1], payload)

            elif primary_instruction == "cat":
                if len(cmd_input) < 2: print("Syntax Requirement: cat <file_name>")
                else: fs.read_file(cmd_input[1])

            elif primary_instruction == "cd":
                if len(cmd_input) < 2: print("Syntax Requirement: cd <directory_name>")
                else: fs.change_directory(cmd_input[1])

            elif primary_instruction == "rm":
                if len(cmd_input) < 2: print("Syntax Requirement: rm <target_node_name>")
                else: fs.delete_item(cmd_input[1])

            elif primary_instruction == "disk_sched":
                if len(cmd_input) < 2: print("Syntax Requirement: disk_sched <cylinder_1,cylinder_2,cylinder_3...>")
                else:
                    tracks_list = [int(x) for x in cmd_input[1].split(",")]
                    disk_scheduler.execute_sstf(tracks_list)

            elif primary_instruction == "mem_stats":
                mem_mgr.print_performance_metrics()

            elif primary_instruction == "help":
                print("\n" + "-"*60)
                print("                SYSTEM APPLICATION EXECUTION MAP")
                print("-"*60)
                print("  login <user>        Swap active validation rules")
                print("  register <u > <r>   Add new user within structural scale limit constraints")
                print("  ls                  List tree elements inside current folder location")
                print("  mkdir <name>        Generate a new sub-folder path location node")
                print("  touch <name>        Generate empty structure indexed file pointer")
                print("  write <name> <txt>  Write stream block string sequence payload over disk blocks")
                print("  cat <name>          Read document content (Maps storage tracks to Page Table elements)")
                print("  cd <dir>            Alter standard workspace location context paths")
                print("  rm <name>           Purge tracking references structural file items safely")
                print("  disk_sched <t1,t2>  Run SSTF Disk scheduling sequence optimizer layout solver")
                print("  mem_stats           Print telemetry diagnostic logs and charts reports")
                print("  exit                Terminate simulation instance loop safety maps")
                print("-"*60 + "\n")

            else:
                print(f"Instruction syntax validation exception error: '{primary_instruction}'. Run 'help'.")

        except Exception as e:
            print(f"Kernel Panic: Instruction stack trap tracking exception: {str(e)}")

if __name__ == "__main__":
    main()