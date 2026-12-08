resource "proxmox_virtual_environment_vm" "app_server" {
  name        = "forgejo-deployed-vm"
  description = "Provisioned via Terraform & Forgejo Actions"
  node_name   = "pve" # Replace with your Proxmox node name
  vm_id       = 201

  clone {
    vm_id = 9000 # Your Cloud-Init template ID
  }

  agent {
    enabled = true
  }

  cpu {
    cores = 2
    type  = "x86-64-v2-AES"
  }

  memory {
    dedicated = 2048
  }

  disk {
    datastore_id = "local-lvm"
    interface    = "scsi0"
    size         = 20
  }

  network_device {
    bridge = "vmbr0"
  }

  initialization {
    ip_config {
      ipv4 {
        address = "dhcp"
      }
    }

    user_account {
      username = "ubuntu"
      keys     = [trimspace(var.vm_ssh_public_key)]
    }
  }
}