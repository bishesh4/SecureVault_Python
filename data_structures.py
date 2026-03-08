"""
data_structures.py - Custom Data Structures
SecureVault: Secure File Transfer System
Module: ST5062CEM Programming and Algorithm 2

Custom user-defined data structures (not using Python built-ins like list/dict).
Implements a Singly Linked List to store transfer history records.
"""


class FileNode:
    """
    Represents a single node in the transfer history linked list.
    Each node stores metadata about one file transfer operation.

    Attributes:
        filename   (str):   Original filename
        operation  (str):   'ENCRYPT' or 'DECRYPT'
        size       (int):   File size in bytes
        timestamp  (str):   When the operation occurred
        status     (str):   'SUCCESS' or 'FAILED'
        next       (FileNode | None): Pointer to next node
    """

    def __init__(self, filename, operation, size, timestamp, status="SUCCESS"):
        self.filename  = filename
        self.operation = operation
        self.size      = size
        self.timestamp = timestamp
        self.status    = status
        self.next      = None  # Pointer to next node

    def __str__(self):
        return (f"[{self.timestamp}] {self.operation} | "
                f"{self.filename} | {self.size} bytes | {self.status}")


class TransferHistory:
    """
    Custom Singly Linked List to store file transfer history.

    Does NOT use Python's built-in list — implements its own
    node-pointer structure from scratch.

    Operations:
        insert()   - O(1)  Add new record at head
        delete()   - O(n)  Remove record by filename
        search()   - O(n)  Find record by filename
        display()  - O(n)  Return all records as list
        size()     - O(n)  Count of records
        clear()    - O(1)  Remove all records
    """

    def __init__(self):
        self.head  = None   # Pointer to first node
        self._size = 0      # Track count manually

    def insert(self, filename, operation, size, timestamp, status="SUCCESS"):
        """
        Inserts a new FileNode at the HEAD of the linked list.
        O(1) time complexity.

        Args:
            filename  (str): Name of the file
            operation (str): 'ENCRYPT' or 'DECRYPT'
            size      (int): File size in bytes
            timestamp (str): Datetime string
            status    (str): 'SUCCESS' or 'FAILED'
        """
        new_node       = FileNode(filename, operation, size, timestamp, status)
        new_node.next  = self.head   # New node points to old head
        self.head      = new_node    # Head is now the new node
        self._size    += 1

    def delete(self, filename):
        """
        Deletes the first node matching the given filename.
        O(n) time complexity.

        Args:
            filename (str): Filename to delete
        Returns:
            bool: True if deleted, False if not found
        """
        current  = self.head
        previous = None

        while current is not None:
            if current.filename == filename:
                if previous is None:
                    # Deleting head node
                    self.head = current.next
                else:
                    # Bypass current node
                    previous.next = current.next
                self._size -= 1
                return True
            previous = current
            current  = current.next

        return False  # Not found

    def search(self, filename):
        """
        Searches for a node by filename.
        O(n) time complexity.

        Args:
            filename (str): Filename to search
        Returns:
            FileNode | None: Found node or None
        """
        current = self.head
        while current is not None:
            if current.filename == filename:
                return current
            current = current.next
        return None

    def display(self):
        """
        Traverses the list and returns all records as a Python list.
        O(n) time complexity.

        Returns:
            list[FileNode]: All nodes in order (newest first)
        """
        records = []
        current = self.head
        while current is not None:
            records.append(current)
            current = current.next
        return records

    def size(self):
        """Returns the number of records. O(1)."""
        return self._size

    def clear(self):
        """Removes all nodes from the list. O(1)."""
        self.head  = None
        self._size = 0

    def __len__(self):
        return self._size

    def __str__(self):
        records = self.display()
        if not records:
            return "TransferHistory: (empty)"
        lines = [str(node) for node in records]
        return "TransferHistory:\n" + "\n".join(lines)
