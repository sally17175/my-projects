-- phpMyAdmin SQL Dump
-- version 5.2.1
-- https://www.phpmyadmin.net/
--
-- Host: 127.0.0.1
-- Generation Time: May 25, 2025 at 02:18 PM
-- Server version: 10.4.32-MariaDB
-- PHP Version: 8.2.12

SET SQL_MODE = "NO_AUTO_VALUE_ON_ZERO";
START TRANSACTION;
SET time_zone = "+00:00";

--
-- Database: secure_health_db1
--
CREATE DATABASE IF NOT EXISTS secure_health_db1 DEFAULT CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci;
USE secure_health_db1;

-- --------------------------------------------------------

--
-- Table structure for table appointments
--

CREATE TABLE appointments (
  id int(11) NOT NULL,
  patient_id int(11) NOT NULL,
  doctor_id int(11) NOT NULL,
  appointment_date datetime NOT NULL,
  status enum('pending','confirmed','cancelled') DEFAULT 'pending',
  created_at timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table doctor_schedules
--

CREATE TABLE doctor_schedules (
  id int(11) NOT NULL,
  doctor_id int(11) NOT NULL,
  day_of_week enum('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday') NOT NULL,
  start_time time NOT NULL,
  end_time time NOT NULL,
  created_at timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table logs
--

CREATE TABLE logs (
  id int(11) NOT NULL,
  user_id int(11) DEFAULT NULL,
  action text NOT NULL,
  action_type enum('login','permission','data_change') DEFAULT NULL,
  created_at timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table medical_records
--

CREATE TABLE medical_records (
  id int(11) NOT NULL,
  patient_id int(11) NOT NULL,
  doctor_id int(11) NOT NULL,
  diagnosis text NOT NULL,
  prescription text NOT NULL,
  created_at timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- --------------------------------------------------------

--
-- Table structure for table users
--

CREATE TABLE users (
  id int(11) NOT NULL,
  username varchar(50) NOT NULL,
  password varchar(255) NOT NULL,
  full_name varchar(100) NOT NULL,
  email varchar(100) DEFAULT NULL,
  phone varchar(20) DEFAULT NULL,
  address text DEFAULT NULL,
  role enum('admin','doctor','patient') NOT NULL,
  specialty varchar(100) DEFAULT '',
  is_active tinyint(1) DEFAULT 1,
  totp_secret varchar(32) DEFAULT NULL,
  created_at timestamp NOT NULL DEFAULT current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

--
-- Dumping data for table users
--

INSERT INTO users (id, username, password, full_name, email, phone, address, role, specialty, is_active, totp_secret, created_at) VALUES
(1, 'admin11', 'admin11', 'Admin User', 'admin@example.com', '1234567890', NULL, 'admin', '', 1, 'F36U6ZVJQVNTBKP2', '2025-05-25 08:43:22'),
(2, 'ali', 'ali', 'ali ali', 'ali@gmail.com', '0125882485205', NULL, 'admin', '', 1, 'ZCMZW5JLC5GXA6XBTJLXFOHXW55KKEJF', '2025-05-25 09:40:33'),
(3, 'hosam', 'hosam', 'hosam mohamed', 'hosam@gmail.com', '012882865254', NULL, 'admin', '', 1, 'IELRWTL23AFXEYOIXR4BOZADYZQWZNKS', '2025-05-25 09:42:14'),
(4, 'laila', 'laila', 'laila ali', 'laila@gmail.com', '0655623655', NULL, 'patient', '', 1, '', '2025-05-25 09:44:00'),
(5, 'ahd', 'ahd', 'ahd ali', 'ahd@gmail.com', '245204851', NULL, 'patient', '', 1, '', '2025-05-25 10:09:55'),
(6, 'mohab', 'mohab', 'mohab mohamed', 'mohab@gmail.com', '018857518522', NULL, 'doctor', '', 1, 'OF2VSZ2FDEBCTLSZ7IPFLDHXJZ7WQ3AL', '2025-05-25 10:19:01');

--
-- Indexes for dumped tables
--

--
-- Indexes for table appointments
--
ALTER TABLE appointments
  ADD PRIMARY KEY (id),
  ADD KEY patient_id (patient_id),
  ADD KEY doctor_id (doctor_id);

--
-- Indexes for table doctor_schedules
--
ALTER TABLE doctor_schedules
  ADD PRIMARY KEY (id),
  ADD KEY doctor_id (doctor_id);

--
-- Indexes for table logs
--
ALTER TABLE logs
  ADD PRIMARY KEY (id),
  ADD KEY user_id (user_id);

--
-- Indexes for table medical_records
--
ALTER TABLE medical_records
  ADD PRIMARY KEY (id),
  ADD KEY patient_id (patient_id),
  ADD KEY doctor_id (doctor_id);

--
-- Indexes for table users
--
ALTER TABLE users
  ADD PRIMARY KEY (id),
  ADD UNIQUE KEY username (username);

--
-- AUTO_INCREMENT for dumped tables
--

--
-- AUTO_INCREMENT for table appointments
--
ALTER TABLE appointments
  MODIFY id int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table doctor_schedules
--
ALTER TABLE doctor_schedules
  MODIFY id int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table logs
--
ALTER TABLE logs
  MODIFY id int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table medical_records
--
ALTER TABLE medical_records
  MODIFY id int(11) NOT NULL AUTO_INCREMENT;

--
-- AUTO_INCREMENT for table users
--
ALTER TABLE users
  MODIFY id int(11) NOT NULL AUTO_INCREMENT, AUTO_INCREMENT=7;

--
-- Constraints for dumped tables
--

--
-- Constraints for table appointments
--
ALTER TABLE appointments
  ADD CONSTRAINT appointments_ibfk_1 FOREIGN KEY (patient_id) REFERENCES users (id),
  ADD CONSTRAINT appointments_ibfk_2 FOREIGN KEY (doctor_id) REFERENCES users (id);

--
-- Constraints for table doctor_schedules
--
ALTER TABLE doctor_schedules
  ADD CONSTRAINT doctor_schedules_ibfk_1 FOREIGN KEY (doctor_id) REFERENCES users (id);

--
-- Constraints for table logs
--
ALTER TABLE logs
  ADD CONSTRAINT logs_ibfk_1 FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL;

--
-- Constraints for table medical_records
--
ALTER TABLE medical_records
  ADD CONSTRAINT medical_records_ibfk_1 FOREIGN KEY (patient_id) REFERENCES users (id),
  ADD CONSTRAINT medical_records_ibfk_2 FOREIGN KEY (doctor_id) REFERENCES users (id);
COMMIT;