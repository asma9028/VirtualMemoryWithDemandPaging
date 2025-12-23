import os
import random
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
PAGE_SIZE = 16          
NUM_FRAMES = 4           
SWAP_SIZE = 16          
KEY = AESGCM.generate_key(bit_length=128)  
aesgcm = AESGCM(KEY)
class Page:
    def __init__(self, pid, page_id, data=None):
        self.pid = pid
        self.page_id = page_id
        self.data = data or bytes([random.randint(0,255) for _ in range(PAGE_SIZE)])
        self.present = False
        self.frame_id = None
        self.swap_slot = None
class Frame:
    def __init__(self, frame_id):
        self.frame_id = frame_id
        self.page = None
class SwapSlot:
    def __init__(self, slot_id):
        self.slot_id = slot_id
        self.data = None
        self.iv = None
class MemoryManager:
    def __init__(self):
        self.frames = [Frame(i) for i in range(NUM_FRAMES)]
        self.swap = [SwapSlot(i) for i in range(SWAP_SIZE)]
        self.page_table = {} 
        self.frame_usage_order = [] 
    def allocate_page(self, pid, page_id):
        page = Page(pid, page_id)
        self.page_table[(pid,page_id)] = page
        self.load_page(page)
        return page

    # Load page into memory (handles page fault)
    def load_page(self, page):
        if page.present:
            print(f"Page {page.page_id} of Process {page.pid} is already in RAM")
            return

        print(f"Page fault! Loading Page {page.page_id} of Process {page.pid}")
        free_frame = self.get_free_frame()
        if not free_frame:
            free_frame = self.evict_page()  # page replacement

        # Decrypt page if swapped
        if page.swap_slot is not None:
            slot = self.swap[page.swap_slot]
            decrypted = aesgcm.decrypt(slot.iv, slot.data, None)
            page.data = decrypted
            print(f"Decrypted Page {page.page_id} from Swap Slot {slot.slot_id}")

        # Load into frame
        free_frame.page = page
        page.frame_id = free_frame.frame_id
        page.present = True
        self.frame_usage_order.append(free_frame.frame_id)

    # Find a free frame
    def get_free_frame(self):
        for frame in self.frames:
            if frame.page is None:
                return frame
        return None

    # Evict a page using FIFO
    def evict_page(self):
        victim_frame_id = self.frame_usage_order.pop(0)
        victim_frame = self.frames[victim_frame_id]
        victim_page = victim_frame.page
        print(f"Evicting Page {victim_page.page_id} of Process {victim_page.pid} from Frame {victim_frame_id}")

        # Encrypt page and store in swap
        slot = self.get_free_swap_slot()
        iv = os.urandom(12)
        ciphertext = aesgcm.encrypt(iv, victim_page.data, None)
        slot.data = ciphertext
        slot.iv = iv
        victim_page.swap_slot = slot.slot_id
        victim_page.present = False
        victim_page.frame_id = None
        victim_frame.page = None

        print(f"Page {victim_page.page_id} stored in Swap Slot {slot.slot_id} (encrypted)")
        return victim_frame

    # Get free swap slot
    def get_free_swap_slot(self):
        for slot in self.swap:
            if slot.data is None:
                return slot
        raise Exception("Swap space full!")

    # Access page (read/write)
    def access_page(self, pid, page_id):
        page = self.page_table.get((pid,page_id))
        if not page:
            print(f"Page {page_id} not allocated. Allocating now...")
            page = self.allocate_page(pid, page_id)
        else:
            self.load_page(page)
        return page.data

# --------------------------
# Simulation
# --------------------------
def demo():
    mm = MemoryManager()
    processes = [1,2]
    # Allocate pages for both processes
    for pid in processes:
        for i in range(3):
            mm.allocate_page(pid, i)

    # Randomly access pages to trigger page faults and evictions
    access_sequence = [(1,0),(2,1),(1,2),(2,0),(1,1),(2,2),(1,0),(2,1)]
    for pid,page_id in access_sequence:
        data = mm.access_page(pid,page_id)
        print(f"Accessed Page {page_id} of Process {pid}: {list(data)}\n")

if __name__ == "__main__":
    demo()
